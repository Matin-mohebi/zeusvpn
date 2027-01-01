package ir.matindesk.zeusvpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import io.nekohasekai.libbox.BoxService;
import io.nekohasekai.libbox.Libbox;
import io.nekohasekai.libbox.SetupOptions;

/**
 * Real Android VPN tunnel: VpnService (TUN) + sing-box libbox core.
 *
 * Lifecycle: MainActivity/NativeBridge obtains VPN consent via
 * VpnService.prepare(), then starts this service with the generated
 * sing-box config. The core is started on a worker thread; UI state only
 * becomes "connected" after BoxService.start() succeeds. Traffic is read
 * from the loopback Clash API of the running core.
 */
public class ZeusVpnService extends VpnService {
    private static final String TAG = "ZeusVPN-Service";
    static final String ACTION_CONNECT = "ir.matindesk.zeusvpn.CONNECT";
    static final String ACTION_DISCONNECT = "ir.matindesk.zeusvpn.DISCONNECT";
    static final String EXTRA_CONFIG = "config";
    static final String EXTRA_NODE_TAG = "nodeTag";
    static final String EXTRA_CLASH_PORT = "clashPort";
    static final String EXTRA_CLASH_SECRET = "clashSecret";

    private static final int NOTIFICATION_ID = 1001;
    private static final String CHANNEL_ID = "zeusvpn_vpn";
    private static volatile ZeusVpnService instance;
    private static volatile boolean libboxReady = false;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private BoxService boxService;
    private Thread trafficThread;
    private volatile boolean trafficRunning = false;
    private int clashPort = 19090;
    private String clashSecret = "zeusvpn-local";

    static boolean isRunning() {
        return instance != null;
    }

    static void requestStop() {
        ZeusVpnService svc = instance;
        if (svc != null) {
            svc.worker.execute(svc::stopTunnel);
        } else {
            VpnState.setDisconnected();
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null) {
            stopSelf();
            return START_NOT_STICKY;
        }
        String action = intent.getAction();
        if (ACTION_DISCONNECT.equals(action)) {
            worker.execute(this::stopTunnel);
            return START_NOT_STICKY;
        }
        if (ACTION_CONNECT.equals(action)) {
            String config = intent.getStringExtra(EXTRA_CONFIG);
            String nodeTag = intent.getStringExtra(EXTRA_NODE_TAG);
            clashPort = intent.getIntExtra(EXTRA_CLASH_PORT, 19090);
            String secret = intent.getStringExtra(EXTRA_CLASH_SECRET);
            if (secret != null && !secret.isEmpty()) clashSecret = secret;
            VpnState.mode = "tun";
            VpnState.setConnecting(nodeTag);
            // Must enter foreground promptly after startForegroundService().
            startForegroundCompat(buildNotification("در حال اتصال…"));
            if (config == null || config.isEmpty()) {
                VpnState.setError("کانفیگ sing-box خالی است");
                stopForeground(true);
                stopSelf();
                return START_NOT_STICKY;
            }
            worker.execute(() -> startTunnel(config));
            return START_STICKY;
        }
        stopSelf();
        return START_NOT_STICKY;
    }

    private synchronized void startTunnel(String config) {
        try {
            stopCoreLocked();
            ensureLibboxSetup();
            VpnState.log("[zeus] sing-box core " + Libbox.version() + " (libbox)");
            Libbox.checkConfig(config);
            BoxService service = Libbox.newService(config, new LibboxPlatform(this));
            service.start();
            boxService = service;
            VpnState.setConnected();
            VpnState.log("[zeus] connected ⚡ (Android TUN)");
            NotificationManager manager = (NotificationManager)
                    getSystemService(Context.NOTIFICATION_SERVICE);
            if (manager != null) {
                String node = VpnState.nodeTag;
                manager.notify(NOTIFICATION_ID, buildNotification(
                        node.isEmpty() ? "متصل ⚡" : "متصل ⚡ · " + node));
            }
            startTrafficPoller();
        } catch (Throwable e) {
            Log.e(TAG, "startTunnel failed", e);
            String message = e.getMessage() != null ? e.getMessage() : String.valueOf(e);
            VpnState.log("[zeus] connect failed: " + message);
            VpnState.setError(message);
            try { stopCoreLocked(); } catch (Throwable ignored) {}
            stopForeground(true);
            stopSelf();
        }
    }

    private synchronized void stopTunnel() {
        VpnState.state = "disconnecting";
        VpnState.changed();
        try {
            stopCoreLocked();
        } catch (Throwable e) {
            Log.w(TAG, "stopTunnel", e);
        }
        VpnState.setDisconnected();
        VpnState.log("[zeus] disconnected");
        stopForeground(true);
        stopSelf();
    }

    /** Caller must hold the monitor (startTunnel/stopTunnel are synchronized). */
    private void stopCoreLocked() {
        trafficRunning = false;
        if (trafficThread != null) {
            trafficThread.interrupt();
            trafficThread = null;
        }
        if (boxService != null) {
            try { boxService.close(); } catch (Throwable e) {
                Log.w(TAG, "boxService.close", e);
            }
            boxService = null;
        }
    }

    private void ensureLibboxSetup() throws Exception {
        if (libboxReady) return;
        File base = getFilesDir();
        File working = new File(base, "sing-box");
        File temp = getCacheDir();
        //noinspection ResultOfMethodCallIgnored
        working.mkdirs();
        SetupOptions options = new SetupOptions();
        options.setBasePath(base.getAbsolutePath());
        options.setWorkingPath(working.getAbsolutePath());
        options.setTempPath(temp.getAbsolutePath());
        options.setFixAndroidStack(true);
        Libbox.setup(options);
        try {
            Libbox.redirectStderr(new File(working, "stderr.log").getAbsolutePath());
        } catch (Throwable ignored) {}
        libboxReady = true;
    }

    // ---- Traffic via loopback Clash API -----------------------------------

    private void startTrafficPoller() {
        trafficRunning = true;
        trafficThread = new Thread(() -> {
            long lastUp = -1, lastDown = -1, lastTime = System.currentTimeMillis();
            while (trafficRunning && "connected".equals(VpnState.state)) {
                try {
                    JSONObject data = clashGet("/connections");
                    if (data != null) {
                        long upTotal = data.optLong("uploadTotal", 0);
                        long downTotal = data.optLong("downloadTotal", 0);
                        JSONArray conns = data.optJSONArray("connections");
                        long now = System.currentTimeMillis();
                        long dt = Math.max(1, now - lastTime);
                        VpnState.up = upTotal;
                        VpnState.down = downTotal;
                        if (lastUp >= 0) {
                            VpnState.upRate = Math.max(0, (upTotal - lastUp) * 1000 / dt);
                            VpnState.downRate = Math.max(0, (downTotal - lastDown) * 1000 / dt);
                        }
                        VpnState.connections = conns != null ? conns.length() : 0;
                        lastUp = upTotal;
                        lastDown = downTotal;
                        lastTime = now;
                        VpnState.changed();
                    }
                } catch (Throwable ignored) {}
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException e) {
                    break;
                }
            }
        }, "zeus-traffic");
        trafficThread.setDaemon(true);
        trafficThread.start();
    }

    private JSONObject clashGet(String path) throws Exception {
        URL url = new URL("http://127.0.0.1:" + clashPort + path);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setConnectTimeout(1500);
        conn.setReadTimeout(1500);
        conn.setRequestProperty("Authorization", "Bearer " + clashSecret);
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                conn.getInputStream(), StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) sb.append(line);
            return new JSONObject(sb.toString());
        } finally {
            conn.disconnect();
        }
    }

    // ---- Notification ------------------------------------------------------

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager manager = (NotificationManager)
                    getSystemService(Context.NOTIFICATION_SERVICE);
            if (manager != null) {
                NotificationChannel channel = new NotificationChannel(
                        CHANNEL_ID, "ZeusVPN VPN", NotificationManager.IMPORTANCE_LOW);
                channel.setDescription("وضعیت اتصال ZeusVPN");
                manager.createNotificationChannel(channel);
            }
        }
    }

    private Notification buildNotification(String text) {
        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent openPending = PendingIntent.getActivity(
                this, 0, openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Intent disconnectIntent = new Intent(this, ZeusVpnService.class);
        disconnectIntent.setAction(ACTION_DISCONNECT);
        PendingIntent disconnectPending = PendingIntent.getService(
                this, 1, disconnectIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder
                .setSmallIcon(android.R.drawable.stat_sys_upload)
                .setContentTitle("ZeusVPN ⚡")
                .setContentText(text)
                .setContentIntent(openPending)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setColor(0xFF7C3AED)
                .addAction(android.R.drawable.ic_menu_close_clear_cancel,
                        "قطع اتصال", disconnectPending)
                .build();
    }

    private void startForegroundCompat(Notification notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    @Override
    public void onRevoke() {
        VpnState.log("[zeus] VPN permission revoked by system/user");
        worker.execute(this::stopTunnel);
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        if (instance == this) instance = null;
        trafficRunning = false;
        synchronized (this) {
            try { stopCoreLocked(); } catch (Throwable ignored) {}
        }
        if ("connected".equals(VpnState.state) || "connecting".equals(VpnState.state)) {
            VpnState.setDisconnected();
        }
        worker.shutdownNow();
        super.onDestroy();
    }
}
