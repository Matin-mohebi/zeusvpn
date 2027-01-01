package ir.matindesk.zeusvpn;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.KeyEvent;
import android.view.ViewGroup;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.Toast;

import org.json.JSONObject;

public class MainActivity extends Activity {
    private static final int REQUEST_VPN_CONSENT = 1001;
    private static final int REQUEST_NOTIFICATIONS = 1002;

    private WebView webView;
    private String pendingConfig;
    private JSONObject pendingOptions;

    private final VpnState.Listener vpnListener = new VpnState.Listener() {
        @Override
        public void onLog(String line) {
            JSONObject payload = new JSONObject();
            try { payload.put("message", line); } catch (Exception ignored) {}
            pushNativeEvent("log", payload.toString());
        }

        @Override
        public void onStatusChanged() {
            pushNativeEvent("status", VpnState.toJson().toString());
            pushNativeEvent("traffic", VpnState.toJson().toString());
        }
    };

    private void pushNativeEvent(String type, String payloadJson) {
        runOnUiThread(() -> {
            if (webView == null) return;
            String js = "window.__zeusNativeEvent && window.__zeusNativeEvent("
                    + JSONObject.quote(type) + "," + JSONObject.quote(payloadJson) + ")";
            webView.evaluateJavascript(js, null);
        });
    }

    void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                        != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                    new String[]{"android.permission.POST_NOTIFICATIONS"},
                    REQUEST_NOTIFICATIONS);
        }
    }

    void requestVpnConsent(Intent consentIntent, String configJson, JSONObject options) {
        pendingConfig = configJson;
        pendingOptions = options;
        startActivityForResult(consentIntent, REQUEST_VPN_CONSENT);
    }

    void startVpnService(String configJson, JSONObject options) {
        Intent intent = new Intent(this, ZeusVpnService.class);
        intent.setAction(ZeusVpnService.ACTION_CONNECT);
        intent.putExtra(ZeusVpnService.EXTRA_CONFIG, configJson);
        intent.putExtra(ZeusVpnService.EXTRA_NODE_TAG,
                options != null ? options.optString("nodeTag", "") : "");
        intent.putExtra(ZeusVpnService.EXTRA_CLASH_PORT,
                options != null ? options.optInt("clashPort", 19090) : 19090);
        intent.putExtra(ZeusVpnService.EXTRA_CLASH_SECRET,
                options != null ? options.optString("clashSecret", "zeusvpn-local")
                        : "zeusvpn-local");
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_VPN_CONSENT) return;
        String config = pendingConfig;
        JSONObject options = pendingOptions;
        pendingConfig = null;
        pendingOptions = null;
        if (resultCode == RESULT_OK && config != null) {
            VpnState.log("[zeus] VPN consent granted");
            startVpnService(config, options);
        } else {
            VpnState.setError("مجوز VPN داده نشد؛ برای اتصال باید در پنجره‌ی سیستم تأیید کنی");
            VpnState.log("[zeus] VPN consent denied");
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        pushNativeEvent("status", VpnState.toJson().toString());
    }

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(Color.parseColor("#0d0618"));
        getWindow().setNavigationBarColor(Color.parseColor("#0d0618"));

        webView = new WebView(this);
        webView.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        webView.setBackgroundColor(Color.parseColor("#0d0618"));

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setDatabaseEnabled(true);
        ws.setLoadWithOverviewMode(true);
        ws.setUseWideViewPort(true);
        ws.setBuiltInZoomControls(false);
        ws.setDisplayZoomControls(false);
        ws.setAllowFileAccess(true);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            ws.setMixedContentMode(WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE);
        }

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return handleUri(request.getUrl());
            }

            @Override
            @SuppressWarnings("deprecation")
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return handleUri(Uri.parse(url));
            }

            private boolean handleUri(Uri uri) {
                String scheme = uri.getScheme();
                if (scheme == null) return false;
                if (scheme.equals("http") || scheme.equals("https") || scheme.equals("file")) {
                    if (scheme.equals("http") || scheme.equals("https")) {
                        try {
                            startActivity(new Intent(Intent.ACTION_VIEW, uri));
                            return true;
                        } catch (ActivityNotFoundException e) { return false; }
                    }
                    return false;
                }
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, uri));
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this,
                            "اپ مورد نظر نصب نیست — لینک کپی شد، در کلاینت Paste کن",
                            Toast.LENGTH_LONG).show();
                }
                return true;
            }
        });

        webView.addJavascriptInterface(new NativeBridge(this), "ZeusNativeAndroid");
        VpnState.addListener(vpnListener);

        setContentView(webView);
        if (savedInstanceState != null) {
            webView.restoreState(savedInstanceState);
        } else {
            webView.loadUrl("file:///android_asset/www/index.html");
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        webView.saveState(outState);
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        if (keyCode == KeyEvent.KEYCODE_BACK) {
            webView.evaluateJavascript(
                    "(function(){var m=document.getElementById('qrModal');if(m&&m.classList.contains('open')){m.classList.remove('open');return 'closed';}return 'open';})()",
                    value -> {
                        if (value != null && value.contains("closed")) return;
                        if (webView.canGoBack()) webView.goBack(); else MainActivity.super.onBackPressed();
                    });
            return true;
        }
        return super.onKeyDown(keyCode, event);
    }

    @Override
    protected void onDestroy() {
        VpnState.removeListener(vpnListener);
        if (webView != null) webView.destroy();
        super.onDestroy();
    }
}
