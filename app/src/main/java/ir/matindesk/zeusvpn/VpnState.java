package ir.matindesk.zeusvpn;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Shared, process-wide VPN state. The VpnService writes it, the
 * JavascriptInterface bridge reads it, and MainActivity forwards events
 * (log / status / traffic) into the WebView UI.
 *
 * State is only ever "connected" after libbox BoxService.start() has
 * returned successfully — never optimistically.
 */
final class VpnState {
    interface Listener {
        void onLog(String line);
        void onStatusChanged();
    }

    static volatile String state = "disconnected"; // disconnected|connecting|connected|disconnecting|error
    static volatile String error = "";
    static volatile String mode = "tun";
    static volatile String nodeTag = "";
    static volatile long startedAt = 0L;
    static volatile long up = 0L;
    static volatile long down = 0L;
    static volatile long upRate = 0L;
    static volatile long downRate = 0L;
    static volatile int connections = 0;

    private static final List<Listener> LISTENERS = new CopyOnWriteArrayList<>();

    private VpnState() {}

    static void addListener(Listener listener) {
        if (listener != null && !LISTENERS.contains(listener)) LISTENERS.add(listener);
    }

    static void removeListener(Listener listener) {
        LISTENERS.remove(listener);
    }

    static void log(String line) {
        if (line == null || line.isEmpty()) return;
        for (Listener l : LISTENERS) {
            try { l.onLog(line); } catch (Throwable ignored) {}
        }
    }

    static void changed() {
        for (Listener l : LISTENERS) {
            try { l.onStatusChanged(); } catch (Throwable ignored) {}
        }
    }

    static void setConnecting(String node) {
        state = "connecting";
        error = "";
        nodeTag = node == null ? "" : node;
        up = down = upRate = downRate = 0L;
        connections = 0;
        startedAt = 0L;
        changed();
    }

    static void setConnected() {
        state = "connected";
        error = "";
        startedAt = System.currentTimeMillis();
        changed();
    }

    static void setDisconnected() {
        state = "disconnected";
        upRate = downRate = 0L;
        connections = 0;
        startedAt = 0L;
        changed();
    }

    static void setError(String message) {
        state = "error";
        error = message == null ? "خطای نامشخص" : message;
        upRate = downRate = 0L;
        connections = 0;
        startedAt = 0L;
        changed();
    }

    static JSONObject toJson() {
        JSONObject o = new JSONObject();
        try {
            o.put("state", state);
            o.put("platform", "android");
            o.put("mode", mode);
            o.put("nodeTag", nodeTag);
            o.put("error", error);
            o.put("startedAt", startedAt);
            o.put("up", up);
            o.put("down", down);
            o.put("upRate", upRate);
            o.put("downRate", downRate);
            o.put("connections", connections);
        } catch (JSONException ignored) {}
        return o;
    }
}
