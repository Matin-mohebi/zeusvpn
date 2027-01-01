package ir.matindesk.zeusvpn;

import android.net.VpnService;
import android.webkit.JavascriptInterface;

import org.json.JSONException;
import org.json.JSONObject;

import io.nekohasekai.libbox.Libbox;

/**
 * JavascriptInterface exposed to the WebView as window.ZeusNativeAndroid.
 * app.js wraps it into the shared window.ZeusNative contract:
 * connect(configJson, optionsJson) / disconnect() / status(), each
 * returning a JSON string. connect() only *starts* the flow (VPN consent
 * dialog if needed, then the foreground VpnService); the UI polls
 * status() and only shows "connected" once the tunnel really started.
 */
final class NativeBridge {
    private final MainActivity activity;

    NativeBridge(MainActivity activity) {
        this.activity = activity;
    }

    @JavascriptInterface
    public String getPlatform() {
        return "android";
    }

    @JavascriptInterface
    public String getCoreVersion() {
        try {
            return Libbox.version();
        } catch (Throwable e) {
            return "";
        }
    }

    @JavascriptInterface
    public String connect(final String configJson, final String optionsJson) {
        JSONObject result = new JSONObject();
        try {
            if (configJson == null || configJson.isEmpty()) {
                return error("کانفیگ خالی است");
            }
            if ("connected".equals(VpnState.state) || "connecting".equals(VpnState.state)) {
                result.put("ok", true);
                result.put("state", VpnState.state);
                return result.toString();
            }
            final JSONObject options = parseOptions(optionsJson);
            activity.runOnUiThread(() -> {
                activity.requestNotificationPermissionIfNeeded();
                android.content.Intent consent = VpnService.prepare(activity);
                if (consent != null) {
                    // First connect (or consent revoked): system dialog.
                    VpnState.setConnecting(options.optString("nodeTag", ""));
                    VpnState.log("[zeus] waiting for VPN consent…");
                    activity.requestVpnConsent(consent, configJson, options);
                } else {
                    activity.startVpnService(configJson, options);
                }
            });
            result.put("ok", true);
            result.put("state", "connecting");
            return result.toString();
        } catch (Throwable e) {
            return error(e.getMessage() != null ? e.getMessage() : String.valueOf(e));
        }
    }

    @JavascriptInterface
    public String disconnect() {
        try {
            ZeusVpnService.requestStop();
            JSONObject result = new JSONObject();
            result.put("ok", true);
            result.put("state", "disconnecting");
            return result.toString();
        } catch (Throwable e) {
            return error(e.getMessage() != null ? e.getMessage() : String.valueOf(e));
        }
    }

    @JavascriptInterface
    public String status() {
        return VpnState.toJson().toString();
    }

    /** Android always uses the TUN tunnel; there is no system-proxy mode. */
    @JavascriptInterface
    public String setSystemProxy(String enabledJson) {
        return error("در اندروید حالت پروکسی سیستمی وجود ندارد؛ اتصال همیشه با تونل VPN (TUN) است");
    }

    private JSONObject parseOptions(String optionsJson) {
        if (optionsJson == null || optionsJson.isEmpty()) return new JSONObject();
        try {
            return new JSONObject(optionsJson);
        } catch (JSONException e) {
            return new JSONObject();
        }
    }

    private String error(String message) {
        JSONObject result = new JSONObject();
        try {
            result.put("ok", false);
            result.put("error", message);
            result.put("state", VpnState.state);
        } catch (JSONException ignored) {}
        return result.toString();
    }
}
