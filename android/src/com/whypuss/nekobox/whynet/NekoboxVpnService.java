package com.whypuss.nekobox.whynet;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.widget.Toast;

import java.io.File;
import java.io.FileDescriptor;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class NekoboxVpnService extends VpnService {
    private static final String TAG = "NekoboxVpnService";
    private static final String CHANNEL_ID = "nekobox_whynet_vpn";
    private static final int NOTIF_ID = 1001;

    public static final String ACTION_START = "com.whypuss.nekobox.whynet.START_VPN";
    public static final String ACTION_STOP = "com.whypuss.nekobox.whynet.STOP_VPN";
    public static final String EXTRA_PROFILE_ID = "profile_id";

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private volatile ParcelFileDescriptor tunInterface;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            executor.execute(this::stopVpnInternal);
            return START_NOT_STICKY;
        }

        long profileId = intent != null ? intent.getLongExtra(EXTRA_PROFILE_ID, 0L) : 0L;
        promoteForeground("正在建立 WhyNet / NekoBox VPN 通道…");
        executor.execute(() -> startVpnInternal(profileId));
        return START_STICKY;
    }

    private void showToast(String msg) {
        new Handler(Looper.getMainLooper()).post(() ->
                Toast.makeText(getApplicationContext(), msg, Toast.LENGTH_LONG).show());
    }

    private void startVpnInternal(long profileId) {
        try {
            if (!CoreProcessManager.ensureStarted(this)) {
                Log.e(TAG, "Core failed to start before VPN establishment");
                showToast("内核启动失败");
                stopVpnInternal();
                return;
            }

            closeTunOnly();

            Builder builder = new Builder();
            builder.setSession("Nekobox WhyNet");
            builder.setMtu(9000);
            builder.addAddress("172.19.0.1", 30);
            builder.addRoute("0.0.0.0", 0);
            builder.addDnsServer("172.19.0.2");
            try {
                builder.addAddress("fdfe:dcba:9876::1", 126);
                builder.addRoute("::", 0);
            } catch (Throwable ignored) {}
            try {
                // Critical: exclude our own UID so libnekobox_core.so (WhyNet TLS+QUIC, sing-box, Xray, Mihomo)
                // never loops back into the Android VPN TUN.
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {}
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false);
            }

            ParcelFileDescriptor pfd = builder.establish();
            if (pfd == null) {
                Log.e(TAG, "VpnService.Builder.establish() returned null (permission missing)");
                showToast("创建 Android VPN 隧道失败，请确认已授予 VPN 权限");
                stopVpnInternal();
                return;
            }
            tunInterface = pfd;

            if (!sendTunFdToCore(pfd.getFileDescriptor())) {
                Log.e(TAG, "Failed to transfer TUN fd to libnekobox_core.so");
                showToast("传递 TUN 通道至内核失败");
                stopVpnInternal();
                return;
            }

            String body = profileId > 0 ? ("{\"profileId\":" + profileId + "}") : "{}";
            CoreProcessManager.HttpResult res = CoreProcessManager.postJsonDetailed("/api/connect", body);
            if (res.code >= 200 && res.code < 300) {
                promoteForeground("WhyNet / NekoBox 混合加速 VPN 运行中");
            } else {
                Log.e(TAG, "Core /api/connect failed HTTP " + res.code + ": " + res.body);
                showToast("连接失败 (" + res.code + "): " + res.body);
                stopVpnInternal();
            }
        } catch (Throwable t) {
            Log.e(TAG, "Error starting VPN", t);
            showToast("启动 VPN 异常: " + t.getMessage());
            stopVpnInternal();
        }
    }

    private void stopVpnInternal() {
        try {
            CoreProcessManager.postJson("/api/disconnect", "{}");
        } catch (Throwable ignored) {}
        clearCoreTunFd();
        closeTunOnly();
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE);
            } else {
                stopForeground(true);
            }
        } catch (Throwable ignored) {}
        stopSelf();
    }

    private void closeTunOnly() {
        ParcelFileDescriptor pfd = tunInterface;
        tunInterface = null;
        if (pfd != null) {
            try {
                pfd.close();
            } catch (Throwable ignored) {}
        }
    }

    private boolean sendTunFdToCore(FileDescriptor fd) {
        File sockFile = CoreProcessManager.getTunSockFile(this);
        for (int attempt = 0; attempt < 20; attempt++) {
            try (LocalSocket socket = new LocalSocket()) {
                socket.connect(new LocalSocketAddress(sockFile.getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
                socket.setSoTimeout(2000);
                socket.setFileDescriptorsForSend(new FileDescriptor[]{fd});
                OutputStream os = socket.getOutputStream();
                os.write(1);
                os.flush();
                InputStream is = socket.getInputStream();
                byte[] resp = new byte[4];
                int n = is.read(resp);
                if (n >= 2 && resp[0] == 'O' && resp[1] == 'K') {
                    return true;
                }
            } catch (Throwable t) {
                Log.w(TAG, "Attempt " + attempt + " to send TUN fd failed: " + t.getMessage());
                try {
                    Thread.sleep(120);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        return false;
    }

    private void clearCoreTunFd() {
        File sockFile = CoreProcessManager.getTunSockFile(this);
        try (LocalSocket socket = new LocalSocket()) {
            socket.connect(new LocalSocketAddress(sockFile.getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
            socket.setSoTimeout(1000);
            socket.getOutputStream().write(0);
            socket.getOutputStream().flush();
        } catch (Throwable ignored) {}
    }

    private void promoteForeground(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm != null) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    "Nekobox WhyNet VPN",
                    NotificationManager.IMPORTANCE_LOW
            );
            nm.createNotificationChannel(ch);
        }

        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(
                this, 0, openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Intent stopIntent = new Intent(this, NekoboxVpnService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 1, stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Notification.Builder nb = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        Notification notif = nb
                .setContentTitle("Nekobox WhyNet")
                .setContentText(text)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentIntent(openPi)
                .setOngoing(true)
                .addAction(0, "断开连接", stopPi)
                .build();

        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTIF_ID, notif);
            }
        } catch (Throwable t) {
            Log.w(TAG, "startForeground fallback: " + t.getMessage());
            try {
                startForeground(NOTIF_ID, notif);
            } catch (Throwable ignored) {}
        }
    }

    @Override
    public void onRevoke() {
        executor.execute(this::stopVpnInternal);
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        closeTunOnly();
        executor.shutdownNow();
        super.onDestroy();
    }
}
