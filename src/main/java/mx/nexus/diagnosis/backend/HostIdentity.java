package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.config.Timing;
import mx.nexus.diagnosis.model.IpPrefix;
import org.xbill.DNS.ReverseMap;

import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

// RESUELVE IDENTIDAD DENTRO DE UNA RUTA; DOS ÁMBITOS CON LA MISMA IP NUNCA COMPARTEN CACHÉ.
public final class HostIdentity {
    private static final int CAPACITY = 1024;
    private static final HostIdentity SHARED = new HostIdentity(System::nanoTime,
            TimeUnit.MINUTES.toNanos(10), TimeUnit.SECONDS.toNanos(30), HostIdentity::lookup);
    private final Map<Key, Entry> cache = new LinkedHashMap<>(32, 0.75f, true);
    private final ProbeCoordinator coordinator;
    private final LongSupplier clock;
    private final long hitTtl, missTtl;
    private final Lookup lookup;

    record Key(String scope, String guid, int ifIndex, String source, List<String> dns, String ip, String mac, boolean local) {
        Key { dns = List.copyOf(dns); }
    }
    record Entry(String value, long expiresAt) {}
    interface Lookup { String resolve(Key key, Settings settings); }

    HostIdentity(LongSupplier clock, long hitTtl, long missTtl, Lookup lookup) {
        this.clock = clock; this.hitTtl = hitTtl; this.missTtl = missTtl; this.lookup = lookup;
        coordinator = new ProbeCoordinator(CAPACITY, clock);
    }

    public static String resolve(String scope, AdapterFacts.Nic nic, String ip, String mac, Settings settings) {
        if (nic == null) return "";
        boolean v6 = ip.indexOf(':') >= 0;
        String source = source(nic, ip, v6);
        List<String> dns = v6 ? nic.dnsV6() : nic.dnsV4();
        boolean local = onLink(nic, ip, v6);
        if (source.isBlank()) return "";
        return SHARED.resolve(new Key(scope, nic.guid(), v6 ? nic.ipv6IfIndex() : nic.ifIndex(), source, dns, ip,
                mac == null ? "" : mac, local), settings);
    }

    String resolve(Key key, Settings settings) {
        return coordinator.measure(key, Duration.ZERO, () -> {
            synchronized (cache) {
                Entry hit = cache.get(key);
                if (hit != null && clock.getAsLong() < hit.expiresAt()) return hit.value();
                cache.remove(key);
            }
            String value = Objects.requireNonNullElse(lookup.resolve(key, settings), "");
            synchronized (cache) {
                cache.put(key, new Entry(value, clock.getAsLong() + (value.isBlank() ? missTtl : hitTtl)));
                while (cache.size() > CAPACITY) cache.remove(cache.keySet().iterator().next());
            }
            return value;
        });
    }

    private static String lookup(Key key, Settings settings) {
        int timeout = settings.timing(Timing.NAME_TIMEOUT);
        try {
            String reverse = ReverseMap.fromAddress(InetAddress.ofLiteral(IpTools.stripZone(key.ip()))).toString();
            for (String resolver: key.dns()) {
                DnsCheck.Result result = DnsCheck.query(key.ifIndex(), key.source(), resolver, reverse, "PTR", timeout);
                if (result.status() == DnsCheck.Status.OK && !result.answers().isEmpty())
                    return clean(result.answers().getFirst());
            }
        } catch (IllegalArgumentException ignored) {}
        return key.local() ? LanName.query(key.ip(), key.source(), key.ifIndex(), settings)
                : LanName.nodeStatus(key.ip(), key.source(), key.ifIndex(), timeout).name();
    }

    private static String clean(String value) {
        String clean = value == null ? "" : value.replace("\"", "").trim();
        return clean.endsWith(".") ? clean.substring(0, clean.length() - 1) : clean;
    }

    private static String source(AdapterFacts.Nic nic, String ip, boolean v6) {
        List<IphlpUnicast> addresses = v6 ? nic.unicastV6() : nic.unicastV4();
        for (IphlpUnicast address: addresses) if (usable(address, ip, v6))
            try { if (new IpPrefix(address.ip(), address.prefix()).contains(ip)) return address.ip(); }
            catch (IllegalArgumentException ignored) {}
        for (IphlpUnicast address: addresses) if (usable(address, ip, v6)) return address.ip();
        return "";
    }

    private static boolean usable(IphlpUnicast address, String ip, boolean v6) {
        return !address.duplicate() && (!v6 || ip.regionMatches(true, 0, "fe80:", 0, 5)
                == address.ip().regionMatches(true, 0, "fe80:", 0, 5));
    }

    private static boolean onLink(AdapterFacts.Nic nic, String ip, boolean v6) {
        for (IphlpUnicast address: v6 ? nic.unicastV6() : nic.unicastV4())
            try { if (new IpPrefix(address.ip(), address.prefix()).contains(ip)) return true; }
            catch (IllegalArgumentException ignored) {}
        return false;
    }
}
