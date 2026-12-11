package com.whypuss.nekobox.whynet;

import android.content.Context;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

public final class CoreProcessManager {
    private static final String TAG = "NekoboxCore";
    public static final String LISTEN_HOST = "127.0.0.1";
    public static final int LISTEN_PORT = 19850;
    public static final String BASE_URL = "http://" + LISTEN_HOST + ":" + LISTEN_PORT;

    private static final Object LOCK = new Object();
    private static Process coreProcess;
    private static String apiToken;
    private static File dataDir;
    private static File tunSockFile;

    private CoreProcessManager() {}

    public static synchronized String getApiToken() {
        if (apiToken == null) {
            byte[] buf = new byte[24];
            new SecureRandom().nextBytes(buf);
            StringBuilder sb = new StringBuilder(buf.length * 2);
            for (byte b : buf) {
                sb.append(String.format("%02x", b & 0xff));
            }
            apiToken = sb.toString();
        }
        return apiToken;
    }

    public static File getTunSockFile(Context ctx) {
        if (tunSockFile == null) {
            File dir = new File(ctx.getFilesDir(), "nekobox");
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
            tunSockFile = new File(dir, "tun.sock");
        }
        return tunSockFile;
    }

    public static boolean ensureStarted(Context ctx) {
        synchronized (LOCK) {
            if (isCoreAlive() && isApiReady()) {
                return true;
            }
            stopLocked();

            dataDir = new File(ctx.getFilesDir(), "nekobox");
            //noinspection ResultOfMethodCallIgnored
            dataDir.mkdirs();
            tunSockFile = new File(dataDir, "tun.sock");

            File yacdFile = new File(dataDir, "yacd.zip");
            if (!yacdFile.exists()) {
                copyAssetIfExists(ctx, "yacd.zip", yacdFile);
            }

            File coreBin = new File(ctx.getApplicationInfo().nativeLibraryDir, "libnekobox_core.so");
            if (!coreBin.exists()) {
                Log.e(TAG, "Missing native core binary: " + coreBin.getAbsolutePath());
                return false;
            }

            String token = getApiToken();
            List<String> cmd = Arrays.asList(
                    coreBin.getAbsolutePath(),
                    "--listen", LISTEN_HOST + ":" + LISTEN_PORT,
                    "--data-dir", dataDir.getAbsolutePath(),
                    "--yacd-zip", yacdFile.getAbsolutePath(),
                    "--tun-sock", tunSockFile.getAbsolutePath()
            );

            try {
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.directory(dataDir);
                pb.redirectErrorStream(true);
                Map<String, String> env = pb.environment();
                env.put("NEKOBOX_API_TOKEN", token);
                env.put("HOME", dataDir.getAbsolutePath());
                env.put("TMPDIR", ctx.getCacheDir().getAbsolutePath());
                coreProcess = pb.start();

                final Process p = coreProcess;
                Thread logThread = new Thread(() -> {
                    try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            Log.i(TAG, line);
                        }
                    } catch (Throwable ignored) {}
                }, "nekobox-core-log");
                logThread.setDaemon(true);
                logThread.start();
            } catch (Throwable t) {
                Log.e(TAG, "Failed to start libnekobox_core.so", t);
                return false;
            }
        }

        // Wait up to 8 seconds for local HTTP API to come online.
        long deadline = System.currentTimeMillis() + 8000L;
        while (System.currentTimeMillis() < deadline) {
            if (isApiReady()) {
                return true;
            }
            try {
                Thread.sleep(120);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return isApiReady();
    }

    public static void stop() {
        synchronized (LOCK) {
            stopLocked();
        }
    }

    private static void stopLocked() {
        if (coreProcess != null) {
            try {
                coreProcess.destroy();
            } catch (Throwable ignored) {}
            coreProcess = null;
        }
    }

    private static boolean isCoreAlive() {
        if (coreProcess == null) return false;
        try {
            coreProcess.exitValue();
            return false;
        } catch (IllegalThreadStateException running) {
            return true;
        }
    }

    public static boolean isApiReady() {
        HttpURLConnection conn = null;
        try {
            URL u = new URL(BASE_URL + "/api/status");
            conn = (HttpURLConnection) u.openConnection();
            conn.setConnectTimeout(500);
            conn.setReadTimeout(800);
            conn.setRequestProperty("X-Neko-Token", getApiToken());
            int code = conn.getResponseCode();
            return code == 200;
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    public static final class HttpResult {
        public final int code;
        public final String body;
        public HttpResult(int code, String body) {
            this.code = code;
            this.body = body;
        }
    }

    public static int postJson(String path, String jsonBody) {
        return postJsonDetailed(path, jsonBody).code;
    }

    public static HttpResult postJsonDetailed(String path, String jsonBody) {
        HttpURLConnection conn = null;
        try {
            URL u = new URL(BASE_URL + path);
            conn = (HttpURLConnection) u.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(15000);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setRequestProperty("X-Neko-Token", getApiToken());
            byte[] payload = (jsonBody == null ? "{}" : jsonBody).getBytes("UTF-8");
            conn.getOutputStream().write(payload);
            conn.getOutputStream().flush();
            int code = conn.getResponseCode();
            InputStream stream = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            StringBuilder sb = new StringBuilder();
            if (stream != null) {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(stream, "UTF-8"))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        sb.append(line);
                    }
                }
            }
            return new HttpResult(code, sb.toString());
        } catch (Throwable t) {
            Log.e(TAG, "postJson " + path + " failed", t);
            return new HttpResult(-1, t.getMessage() != null ? t.getMessage() : "network error");
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static void copyAssetIfExists(Context ctx, String assetName, File dst) {
        try (InputStream in = ctx.getAssets().open(assetName);
             FileOutputStream out = new FileOutputStream(dst)) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
        } catch (Throwable ignored) {}
    }
}
