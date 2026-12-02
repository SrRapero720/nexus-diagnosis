package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Adapter;
import org.xbill.DNS.ReverseMap;

import java.util.List;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

import static mx.nexus.diagnosis.config.NexusConfig.LAN;

/** Resuelve identidad dentro de una ruta, dos ámbitos con la misma IP nunca comparten caché. */
public final class HostIdentity {
    private static final int CAPACITY = 1024;
    private static final HostIdentity SHARED = new HostIdentity(System::nanoTime,
            TimeUnit.MINUTES.toNanos(10), TimeUnit.SECONDS.toNanos(30), HostIdentity::lookup);
    private final Map<Key, Entry> cache = new LinkedHashMap<>(32, 0.75f, true);
    private final ProbeCoordinator coordinator;
    private final LongSupplier clock;
    private final long hitTtl, missTtl;
    private final Lookup lookup;

    record Key(String scope, String guid, int ifIndex, Ip source, List<Ip> dns, Ip ip, Mac mac, boolean local) {
        Key { dns = List.copyOf(dns); }
    }
    record Entry(String value, long expiresAt) {}
    interface Lookup { String resolve(Key key); }

    HostIdentity(LongSupplier clock, long hitTtl, long missTtl, Lookup lookup) {
        this.clock = clock; this.hitTtl = hitTtl; this.missTtl = missTtl; this.lookup = lookup;
        coordinator = new ProbeCoordinator(CAPACITY, clock);
    }

    /** Devuelve el nombre del equipo para la IP en el ámbito y adaptador dados, o vacío si no se conoce. */
    public static String resolve(String scope, Adapter nic, Ip ip, Mac mac) {
        if (nic == null || ip == null) return "";
        boolean v6 = ip.v6();
        AssignedIp source = nic.source(ip);
        if (source == null) return "";
        boolean local = (v6 ? nic.unicastV6() : nic.unicastV4()).stream().anyMatch(address -> address.network().contains(ip));
        return SHARED.resolve(new Key(scope, nic.guid(), v6 ? nic.ipv6IfIndex() : nic.ifIndex(), source.ip(),
                v6 ? nic.dnsV6() : nic.dnsV4(), ip, mac, local));
    }

    String resolve(Key key) {
        return coordinator.measure(key, Duration.ZERO, () -> {
            synchronized (cache) {
                Entry hit = cache.get(key);
                if (hit != null && clock.getAsLong() < hit.expiresAt()) return hit.value();
                cache.remove(key);
            }
            String value = Objects.requireNonNullElse(lookup.resolve(key), "");
            synchronized (cache) {
                cache.put(key, new Entry(value, clock.getAsLong() + (value.isBlank() ? missTtl : hitTtl)));
                while (cache.size() > CAPACITY) cache.remove(cache.keySet().iterator().next());
            }
            return value;
        });
    }

    // PRIMERO EL PTR DE LOS DNS DE LA INTERFAZ; SIN NOMBRE, NETBIOS/mDNS EN EL ENLACE O SOLO NETBIOS SI ESTA ENRUTADO
    private static String lookup(Key key) {
        int timeout = LAN.nameMs;
        String reverse = ReverseMap.fromAddress(key.ip().unzoned().inet()).toString();
        for (Ip resolver: key.dns()) {
            DnsCheck.Result result = DnsCheck.query(key.ifIndex(), key.source(), resolver, reverse, "PTR", timeout);
            if (result.status() == DnsCheck.Status.OK && !result.answers().isEmpty())
                return clean(result.answers().getFirst());
        }
        return key.local() ? LanName.query(key.ip(), key.source(), key.ifIndex())
                : LanName.nodeStatus(key.ip(), key.source(), key.ifIndex(), timeout).name();
    }

    private static String clean(String value) {
        String clean = value == null ? "" : value.replace("\"", "").trim();
        return clean.endsWith(".") ? clean.substring(0, clean.length() - 1) : clean;
    }
}
