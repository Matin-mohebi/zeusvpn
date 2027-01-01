package ir.matindesk.zeusvpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.IpPrefix;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.ProxyInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.system.OsConstants;
import android.util.Base64;
import android.util.Log;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.nekohasekai.libbox.InterfaceUpdateListener;
import io.nekohasekai.libbox.Libbox;
import io.nekohasekai.libbox.LocalDNSTransport;
import io.nekohasekai.libbox.NetworkInterface;
import io.nekohasekai.libbox.NetworkInterfaceIterator;
import io.nekohasekai.libbox.PlatformInterface;
import io.nekohasekai.libbox.RoutePrefix;
import io.nekohasekai.libbox.RoutePrefixIterator;
import io.nekohasekai.libbox.StringBox;
import io.nekohasekai.libbox.StringIterator;
import io.nekohasekai.libbox.TunOptions;
import io.nekohasekai.libbox.WIFIState;

/**
 * libbox PlatformInterface implementation (sing-box v1.12.12, gomobile).
 *
 * Method signatures mirror experimental/libbox/platform.go at the pinned
 * tag: Go `error` returns become `throws Exception`, int32 becomes int.
 * openTun builds the Android VPN interface from the sing-box TUN options
 * and returns its file descriptor; outbound sockets are protected from
 * the tunnel via VpnService.protect() in autoDetectInterfaceControl().
 */
final class LibboxPlatform implements PlatformInterface {
    private static final String TAG = "ZeusVPN-Platform";

    private final ZeusVpnService service;
    private final ConnectivityManager connectivity;
    private ConnectivityManager.NetworkCallback networkCallback;
    private InterfaceUpdateListener interfaceListener;
    private final Map<Network, Boolean> monitoredNetworks = new LinkedHashMap<>();
    private List<String> cachedCertificates;

    LibboxPlatform(ZeusVpnService service) {
        this.service = service;
        this.connectivity = (ConnectivityManager)
                service.getSystemService(Context.CONNECTIVITY_SERVICE);
    }

    // ---- DNS ------------------------------------------------------------

    @Override
    public LocalDNSTransport localDNSTransport() {
        // ZeusVPN configs use UDP DNS servers (remote via proxy, local direct);
        // no platform "local" DNS transport is registered.
        return null;
    }

    @Override
    public void clearDNSCache() {}

    // ---- Interface control / TUN ----------------------------------------

    @Override
    public boolean usePlatformAutoDetectInterfaceControl() {
        return true;
    }

    @Override
    public void autoDetectInterfaceControl(int fd) throws Exception {
        if (!service.protect(fd)) {
            throw new Exception("protect() failed for outbound socket fd=" + fd);
        }
    }

    @Override
    public int openTun(TunOptions options) throws Exception {
        ZeusVpnService.Builder builder = service.new Builder();
        builder.setSession("ZeusVPN");
        int mtu = options.getMTU();
        builder.setMtu(mtu > 0 ? mtu : 9000);
        builder.setBlocking(false);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false);
        }

        boolean hasAddress = false;
        RoutePrefixIterator inet4 = options.getInet4Address();
        while (inet4.hasNext()) {
            RoutePrefix p = inet4.next();
            builder.addAddress(p.address(), p.prefix());
            hasAddress = true;
        }
        RoutePrefixIterator inet6 = options.getInet6Address();
        while (inet6.hasNext()) {
            RoutePrefix p = inet6.next();
            builder.addAddress(p.address(), p.prefix());
            hasAddress = true;
        }
        if (!hasAddress) {
            throw new Exception("TUN options contain no interface address");
        }

        String dnsServer = null;
        try {
            StringBox dns = options.getDNSServerAddress();
            if (dns != null && dns.getValue() != null && !dns.getValue().isEmpty()) {
                dnsServer = dns.getValue();
            }
        } catch (Exception ignored) {}
        // DNS queries are hijacked by sing-box (hijack-dns rule); the system
        // DNS server only needs to be routed into the tunnel.
        builder.addDnsServer(dnsServer != null ? dnsServer : "1.1.1.1");

        if (options.getAutoRoute()) {
            boolean hasRoute = false;
            hasRoute |= addRoutes(builder, options.getInet4RouteRange());
            hasRoute |= addRoutes(builder, options.getInet6RouteRange());
            if (!hasRoute) {
                hasRoute |= addRoutes(builder, options.getInet4RouteAddress());
                hasRoute |= addRoutes(builder, options.getInet6RouteAddress());
            }
            if (!hasRoute) {
                builder.addRoute("0.0.0.0", 0);
                builder.addRoute("::", 0);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                excludeRoutes(builder, options.getInet4RouteExcludeAddress());
                excludeRoutes(builder, options.getInet6RouteExcludeAddress());
            }
        }

        List<String> includePackages = drain(options.getIncludePackage());
        List<String> excludePackages = drain(options.getExcludePackage());
        if (!includePackages.isEmpty()) {
            for (String pkg : includePackages) {
                try { builder.addAllowedApplication(pkg); }
                catch (PackageManager.NameNotFoundException ignored) {}
            }
        } else {
            // Never route our own traffic (core sockets are also protect()ed).
            try { builder.addDisallowedApplication(service.getPackageName()); }
            catch (PackageManager.NameNotFoundException ignored) {}
            for (String pkg : excludePackages) {
                try { builder.addDisallowedApplication(pkg); }
                catch (PackageManager.NameNotFoundException ignored) {}
            }
        }

        if (options.isHTTPProxyEnabled()
                && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setHttpProxy(ProxyInfo.buildDirectProxy(
                    options.getHTTPProxyServer(),
                    options.getHTTPProxyServerPort(),
                    drain(options.getHTTPProxyBypassDomain())));
        }

        ParcelFileDescriptor pfd = builder.establish();
        if (pfd == null) {
            throw new Exception("VpnService.establish() returned null "
                    + "(VPN consent revoked or another VPN is active)");
        }
        VpnState.log("[zeus] TUN interface established (mtu=" + (mtu > 0 ? mtu : 9000) + ")");
        return pfd.detachFd();
    }

    private boolean addRoutes(ZeusVpnService.Builder builder, RoutePrefixIterator it) {
        boolean added = false;
        while (it != null && it.hasNext()) {
            RoutePrefix p = it.next();
            builder.addRoute(p.address(), p.prefix());
            added = true;
        }
        return added;
    }

    private void excludeRoutes(ZeusVpnService.Builder builder, RoutePrefixIterator it) {
        while (it != null && it.hasNext()) {
            RoutePrefix p = it.next();
            try {
                builder.excludeRoute(new IpPrefix(
                        InetAddress.getByName(p.address()), p.prefix()));
            } catch (Exception ignored) {}
        }
    }

    private List<String> drain(StringIterator it) {
        List<String> out = new ArrayList<>();
        while (it != null && it.hasNext()) out.add(it.next());
        return out;
    }

    // ---- Logging / misc ---------------------------------------------------

    @Override
    public void writeLog(String message) {
        Log.i(TAG, message);
        VpnState.log(message);
    }

    @Override
    public boolean useProcFS() {
        return false;
    }

    @Override
    public boolean underNetworkExtension() {
        return false;
    }

    @Override
    public boolean includeAllNetworks() {
        return false;
    }

    @Override
    public WIFIState readWIFIState() {
        try {
            WifiManager wifi = (WifiManager) service.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wifi != null) {
                WifiInfo info = wifi.getConnectionInfo();
                if (info != null) {
                    String ssid = info.getSSID();
                    if (ssid == null || "<unknown ssid>".equals(ssid)) ssid = "";
                    if (ssid.length() >= 2 && ssid.startsWith("\"") && ssid.endsWith("\"")) {
                        ssid = ssid.substring(1, ssid.length() - 1);
                    }
                    String bssid = info.getBSSID();
                    return Libbox.newWIFIState(ssid, bssid == null ? "" : bssid);
                }
            }
        } catch (Throwable ignored) {}
        return Libbox.newWIFIState("", "");
    }

    @Override
    public StringIterator systemCertificates() {
        if (cachedCertificates == null) {
            cachedCertificates = new ArrayList<>();
            try {
                KeyStore store = KeyStore.getInstance("AndroidCAStore");
                store.load(null, null);
                Enumeration<String> aliases = store.aliases();
                while (aliases.hasMoreElements()) {
                    Certificate cert = store.getCertificate(aliases.nextElement());
                    if (cert == null) continue;
                    String pem = "-----BEGIN CERTIFICATE-----\n"
                            + Base64.encodeToString(cert.getEncoded(), Base64.DEFAULT)
                            + "-----END CERTIFICATE-----\n";
                    cachedCertificates.add(pem);
                }
            } catch (Throwable e) {
                Log.w(TAG, "systemCertificates failed", e);
            }
        }
        return new Iterators.Strings(cachedCertificates);
    }

    @Override
    public void sendNotification(io.nekohasekai.libbox.Notification notification) throws Exception {
        NotificationManager manager = (NotificationManager)
                service.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;
        String channelId = "zeusvpn_alerts";
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(new NotificationChannel(
                    channelId, "ZeusVPN", NotificationManager.IMPORTANCE_DEFAULT));
        }
        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(service, channelId)
                : new Notification.Builder(service);
        builder.setSmallIcon(android.R.drawable.stat_sys_upload)
                .setContentTitle(notification.getTitle())
                .setContentText(notification.getBody())
                .setAutoCancel(true);
        int id = notification.getIdentifier() != null
                ? notification.getIdentifier().hashCode() : 2001;
        manager.notify(id, builder.build());
    }

    // ---- Process / package lookup ----------------------------------------

    @Override
    public int findConnectionOwner(int ipProtocol, String sourceAddress, int sourcePort,
                                   String destinationAddress, int destinationPort)
            throws Exception {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            throw new Exception("findConnectionOwner requires Android 10+");
        }
        int uid = connectivity.getConnectionOwnerUid(
                ipProtocol,
                new InetSocketAddress(sourceAddress, sourcePort),
                new InetSocketAddress(destinationAddress, destinationPort));
        if (uid == Process.INVALID_UID) {
            throw new Exception("connection owner not found");
        }
        return uid;
    }

    @Override
    public String packageNameByUid(int uid) throws Exception {
        String[] packages = service.getPackageManager().getPackagesForUid(uid);
        return packages != null && packages.length > 0 ? packages[0] : "";
    }

    @Override
    public int uidByPackageName(String packageName) throws Exception {
        return service.getPackageManager().getPackageUid(packageName, 0);
    }

    // ---- Default interface monitor ---------------------------------------

    @Override
    public synchronized void startDefaultInterfaceMonitor(InterfaceUpdateListener listener)
            throws Exception {
        interfaceListener = listener;
        if (networkCallback != null) {
            pushDefaultInterface();
            return;
        }
        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                synchronized (LibboxPlatform.this) {
                    monitoredNetworks.put(network, Boolean.TRUE);
                }
                pushDefaultInterface();
            }

            @Override
            public void onLost(Network network) {
                synchronized (LibboxPlatform.this) {
                    monitoredNetworks.remove(network);
                }
                pushDefaultInterface();
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties lp) {
                pushDefaultInterface();
            }

            @Override
            public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                pushDefaultInterface();
            }
        };
        NetworkRequest request = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();
        connectivity.registerNetworkCallback(request, networkCallback);
        pushDefaultInterface();
    }

    @Override
    public synchronized void closeDefaultInterfaceMonitor(InterfaceUpdateListener listener)
            throws Exception {
        if (networkCallback != null) {
            try { connectivity.unregisterNetworkCallback(networkCallback); }
            catch (Throwable ignored) {}
            networkCallback = null;
        }
        monitoredNetworks.clear();
        interfaceListener = null;
    }

    private void pushDefaultInterface() {
        InterfaceUpdateListener listener;
        List<Network> networks;
        synchronized (this) {
            listener = interfaceListener;
            networks = new ArrayList<>(monitoredNetworks.keySet());
        }
        if (listener == null) return;
        // Prefer the most recently available non-VPN network with a name.
        for (int i = networks.size() - 1; i >= 0; i--) {
            Network network = networks.get(i);
            LinkProperties lp = connectivity.getLinkProperties(network);
            NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
            if (lp == null || lp.getInterfaceName() == null) continue;
            int index = -1;
            try {
                java.net.NetworkInterface ni =
                        java.net.NetworkInterface.getByName(lp.getInterfaceName());
                if (ni != null) index = ni.getIndex();
            } catch (Throwable ignored) {}
            boolean expensive = caps == null
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
            listener.updateDefaultInterface(lp.getInterfaceName(), index, expensive, false);
            return;
        }
        // Fall back to the active network if it is not our VPN.
        Network active = connectivity.getActiveNetwork();
        if (active != null) {
            NetworkCapabilities caps = connectivity.getNetworkCapabilities(active);
            LinkProperties lp = connectivity.getLinkProperties(active);
            if (caps != null && lp != null && lp.getInterfaceName() != null
                    && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                int index = -1;
                try {
                    java.net.NetworkInterface ni =
                            java.net.NetworkInterface.getByName(lp.getInterfaceName());
                    if (ni != null) index = ni.getIndex();
                } catch (Throwable ignored) {}
                boolean expensive =
                        !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
                listener.updateDefaultInterface(lp.getInterfaceName(), index, expensive, false);
                return;
            }
        }
        listener.updateDefaultInterface("", -1, false, false);
    }

    // ---- Interface enumeration -------------------------------------------

    @Override
    public NetworkInterfaceIterator getInterfaces() throws Exception {
        List<NetworkInterface> result = new ArrayList<>();
        List<java.net.NetworkInterface> javaInterfaces = new ArrayList<>();
        Enumeration<java.net.NetworkInterface> enumeration =
                java.net.NetworkInterface.getNetworkInterfaces();
        if (enumeration != null) {
            while (enumeration.hasMoreElements()) javaInterfaces.add(enumeration.nextElement());
        }

        for (Network network : connectivity.getAllNetworks()) {
            LinkProperties lp = connectivity.getLinkProperties(network);
            NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
            if (lp == null || caps == null || lp.getInterfaceName() == null) continue;
            java.net.NetworkInterface ni = null;
            for (java.net.NetworkInterface candidate : javaInterfaces) {
                if (candidate.getName().equals(lp.getInterfaceName())) {
                    ni = candidate;
                    break;
                }
            }
            if (ni == null) continue;

            NetworkInterface iface = new NetworkInterface();
            iface.setIndex(ni.getIndex());
            try { iface.setMTU(ni.getMTU()); } catch (Throwable ignored) {}
            iface.setName(ni.getName());

            List<String> addresses = new ArrayList<>();
            for (InterfaceAddress ia : ni.getInterfaceAddresses()) {
                InetAddress addr = ia.getAddress();
                if (addr == null) continue;
                String host = addr.getHostAddress();
                if (host == null) continue;
                int zone = host.indexOf('%');
                if (zone >= 0) host = host.substring(0, zone);
                if (addr instanceof Inet6Address) {
                    try {
                        host = Inet6Address.getByAddress(addr.getAddress()).getHostAddress();
                    } catch (Throwable ignored) {}
                }
                addresses.add(host + "/" + ia.getNetworkPrefixLength());
            }
            iface.setAddresses(new Iterators.Strings(addresses));

            int flags = 0;
            try {
                if (ni.isUp()) flags |= OsConstants.IFF_UP | OsConstants.IFF_RUNNING;
                if (ni.isLoopback()) flags |= OsConstants.IFF_LOOPBACK;
                if (ni.isPointToPoint()) flags |= OsConstants.IFF_POINTOPOINT;
                if (ni.supportsMulticast()) flags |= OsConstants.IFF_MULTICAST;
            } catch (Throwable ignored) {}
            iface.setFlags(flags);

            int type;
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                type = Libbox.InterfaceTypeWIFI;
            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                type = Libbox.InterfaceTypeCellular;
            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                type = Libbox.InterfaceTypeEthernet;
            } else {
                type = Libbox.InterfaceTypeOther;
            }
            iface.setType(type);

            List<String> dnsServers = new ArrayList<>();
            for (InetAddress dns : lp.getDnsServers()) {
                if (dns.getHostAddress() != null) dnsServers.add(dns.getHostAddress());
            }
            iface.setDNSServer(new Iterators.Strings(dnsServers));
            iface.setMetered(
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED));
            result.add(iface);
        }
        return new Iterators.Interfaces(result);
    }
}
