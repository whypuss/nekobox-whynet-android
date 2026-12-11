package com.whypuss.nekobox.whynet;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

public class MainActivity extends Activity {
    private static final int REQ_VPN_CONSENT = 9001;
    private static final int REQ_NOTIF_PERM = 9002;

    private WebView webView;
    private View splashView;
    private long pendingProfileId = 0L;

    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF_PERM);
            }
        }

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#141218"));

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#141218"));
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setDatabaseEnabled(true);
        ws.setUseWideViewPort(true);
        ws.setLoadWithOverviewMode(true);
        ws.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        webView.addJavascriptInterface(new AndroidBridge(), "NekoboxAndroid");
        webView.setWebChromeClient(new WebChromeClient());
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri u = request.getUrl();
                if (u != null && ("127.0.0.1".equals(u.getHost()) || "localhost".equals(u.getHost()))) {
                    return false;
                }
                if (u != null) {
                    try {
                        startActivity(new Intent(Intent.ACTION_VIEW, u));
                    } catch (Throwable ignored) {}
                }
                return true;
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                if (splashView != null) {
                    splashView.setVisibility(View.GONE);
                }
            }
        });

        splashView = buildSplashView();
        root.addView(webView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        root.addView(splashView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        setContentView(root);

        bootCoreAndLoadUI(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleDeepLink(intent);
    }

    private View buildSplashView() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER);
        box.setBackgroundColor(Color.parseColor("#141218"));

        TextView title = new TextView(this);
        title.setText("Nekobox WhyNet");
        title.setTextSize(24f);
        title.setTextColor(Color.parseColor("#FB7299"));
        title.setGravity(Gravity.CENTER);

        TextView sub = new TextView(this);
        sub.setText("正在启动 WhyNet + sing-box + Xray + Mihomo 内核…");
        sub.setTextSize(13f);
        sub.setTextColor(Color.parseColor("#B8B2C2"));
        sub.setPadding(0, 16, 0, 32);
        sub.setGravity(Gravity.CENTER);

        ProgressBar pb = new ProgressBar(this);
        box.addView(title);
        box.addView(sub);
        box.addView(pb);
        return box;
    }

    private void bootCoreAndLoadUI(final Intent initialIntent) {
        new Thread(() -> {
            boolean ok = CoreProcessManager.ensureStarted(getApplicationContext());
            if (ok) {
                handleDeepLink(initialIntent);
            }
            runOnUiThread(() -> {
                if (ok) {
                    String url = CoreProcessManager.BASE_URL + "/?token=" + CoreProcessManager.getApiToken();
                    webView.loadUrl(url);
                } else {
                    Toast.makeText(MainActivity.this, "内核启动失败，请检查设备架构 (arm64/x86_64)", Toast.LENGTH_LONG).show();
                }
            });
        }, "nekobox-boot").start();
    }

    private void handleDeepLink(Intent intent) {
        if (intent == null) return;
        Uri data = intent.getData();
        if (data == null) return;
        String raw = data.toString();
        if (raw.startsWith("whynet://")) {
            final String escaped = raw.replace("\\", "\\\\").replace("\"", "\\\"");
            new Thread(() -> {
                CoreProcessManager.postJson("/api/profiles/import", "{\"input\":\"" + escaped + "\",\"groupId\":1}");
                runOnUiThread(() -> {
                    Toast.makeText(MainActivity.this, "已导入 WhyNet 节点", Toast.LENGTH_SHORT).show();
                    if (webView != null) webView.reload();
                });
            }).start();
        }
    }

    private void requestAndStartVpn(long profileId) {
        pendingProfileId = profileId;
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            startActivityForResult(consent, REQ_VPN_CONSENT);
        } else {
            launchVpnService(profileId);
        }
    }

    private void launchVpnService(long profileId) {
        Intent svc = new Intent(this, NekoboxVpnService.class);
        svc.setAction(NekoboxVpnService.ACTION_START);
        svc.putExtra(NekoboxVpnService.EXTRA_PROFILE_ID, profileId);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svc);
        } else {
            startService(svc);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_CONSENT) {
            if (resultCode == RESULT_OK) {
                launchVpnService(pendingProfileId);
            } else {
                Toast.makeText(this, "未授予 Android VPN 权限，无法启动全局隧道", Toast.LENGTH_SHORT).show();
            }
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            moveTaskToBack(true);
        }
    }

    private final class AndroidBridge {
        @JavascriptInterface
        public void startVpn(long profileId) {
            runOnUiThread(() -> requestAndStartVpn(profileId));
        }

        @JavascriptInterface
        public void stopVpn() {
            runOnUiThread(() -> {
                Intent svc = new Intent(MainActivity.this, NekoboxVpnService.class);
                svc.setAction(NekoboxVpnService.ACTION_STOP);
                startService(svc);
            });
        }

        @JavascriptInterface
        public void copyText(String text) {
            runOnUiThread(() -> {
                ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("Nekobox", text));
                }
            });
        }

        @JavascriptInterface
        public void openExternalUrl(String url) {
            runOnUiThread(() -> {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
                } catch (Throwable ignored) {}
            });
        }
    }
}
