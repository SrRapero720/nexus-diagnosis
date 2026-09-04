package com.nexus.diagnosis.report;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import com.nexus.diagnosis.net.IpTools;
import com.nexus.diagnosis.net.Topology;
import com.nexus.diagnosis.data.HostEvidence;
import com.nexus.diagnosis.report.DiagnosisReport.TopologyDevice;
import com.nexus.diagnosis.report.DiagnosisReport.SubnetNode;

/**
 * Retencion del mapa de red del lado del modelo. La topologia se pintaba fila a fila en {@code DashboardView} y
 * el enriquecimiento (OUI + DNS inverso + tipo) se fusionaba solo en el hilo de JavaFX; leerlo de vuelta seria
 * raspar la UI. Este acumulador thread-safe se actualiza en los mismos dos puntos que alimentan la UI (el upsert
 * de {@code addSubnet} y el fin del enriquecimiento) para que el reporte muestre los mismos dispositivos
 * enriquecidos que la pantalla, sin duplicar la logica de descubrimiento.
 */
public final class LiveTopology {

    /** Semilla de un dispositivo recien descubierto (sin enriquecer): IP, MAC, si es router, tipo base y sus IPv6. */
    public record TopoSeed(String ip, String mac, boolean router, String baseKind, String v6, String v6Local,
                           HostEvidence evidence) {
        public TopoSeed {
            evidence = evidence == null ? HostEvidence.NONE : evidence;
        }

        public TopoSeed(String ip, String mac, boolean router, String baseKind, String v6, String v6Local) {
            this(ip, mac, router, baseKind, v6, v6Local, HostEvidence.NONE);
        }
    }

    // UN DISPOSITIVO QUE LLEVA ESTE TIEMPO SIN RESPONDER SE OLVIDA: SI NO, UNA RED CON DHCP ROTATIVO CRECE SIN FRENO
    private static final long OFFLINE_TTL_MS = 30 * 60_000L;
    // UNA RONDA TRANSITORIA SIN RUTA/ARP NO RETIRA SU RED; DOS RONDAS COMPLETAS AUSENTE SI SON EVIDENCIA DE QUE DESAPARECIO
    private static final int SUBNET_MISSES = 2;

    // ESTADO MUTABLE POR DISPOSITIVO: LOS HILOS DE POOL/ENRIQUECIMIENTO ESCRIBEN, EL HILO DEL REPORTE LEE
    private static final class Dev {
        final String ip;
        volatile String mac = "";
        volatile boolean router;
        volatile boolean online = true;
        volatile long offlineSince;
        volatile String name;
        volatile String kindLabel;
        volatile String vendor;
        volatile String hostname = "";
        volatile String v6 = "";
        volatile String v6Local = "";
        volatile HostEvidence evidence = HostEvidence.NONE;

        Dev(String ip) { this.ip = ip; }
    }

    private static final class Sub {
        volatile String label = "";
        volatile String glyph = "";
        volatile String coverage = "";
        volatile Topology.Kind kind = Topology.Kind.PRIMARY_DHCP;
        volatile Topology.Layout layout = Topology.Layout.CHAIN;
        volatile int order;
        final Map<String, Dev> devices = new ConcurrentHashMap<>();
    }

    private final Map<String, Sub> subnets = new ConcurrentHashMap<>();
    private final Map<String, Integer> subnetMisses = new ConcurrentHashMap<>();
    private volatile long updatedAt;

    // UPSERT DE UNA SUBRED (addSubnet): CONSERVA EL ENRIQUECIMIENTO PREVIO Y MARCA OFFLINE LOS AUSENTES DEL RESCAN
    public void upsert(String cidr, String label, String glyph, Topology.Kind kind, Topology.Layout layout, int order,
                       List<TopoSeed> seeds, String coverage) {
        Sub s = subnets.computeIfAbsent(cidr, k -> new Sub());
        s.label = label;
        s.glyph = glyph;
        s.coverage = coverage == null ? "" : coverage;
        s.kind = kind;
        s.layout = layout;
        s.order = order;
        Set<String> live = new HashSet<>();
        for (TopoSeed seed: seeds) {
            live.add(seed.ip());
            Dev d = s.devices.computeIfAbsent(seed.ip(), Dev::new);
            String mac = seed.mac() == null ? "" : seed.mac();
            if (!d.mac.isEmpty() && !mac.isEmpty() && !d.mac.equalsIgnoreCase(mac)) {
                d.name = seed.ip();
                d.kindLabel = seed.baseKind();
                d.vendor = null;
                d.hostname = "";
                d.v6 = "";
                d.v6Local = "";
                d.evidence = HostEvidence.NONE;
            }
            d.mac = mac;
            d.router = seed.router();
            d.online = true;
            d.offlineSince = 0;
            if (d.kindLabel == null) d.kindLabel = seed.baseKind();
            if (d.name == null) d.name = seed.ip();
            // ESPEJO DE adoptFacts: LAS IPv6 DEL NDP SE ADOPTAN CUANDO LLEGAN, SIN BORRARSE EN UN RESCAN SIN NDP
            if (d.v6.isEmpty() && seed.v6() != null && !seed.v6().isEmpty()) d.v6 = seed.v6();
            if (d.v6Local.isEmpty() && seed.v6Local() != null && !seed.v6Local().isEmpty()) d.v6Local = seed.v6Local();
            d.evidence = d.evidence.merge(seed.evidence());
        }
        // ESPEJO DE mergeRows: UN DISPOSITIVO YA CONOCIDO QUE NO RESPONDE EN EL RESCAN QUEDA DESCONECTADO Y, PASADO
        // EL TTL, SE OLVIDA; SI NO, EL REPORTE ACABA LISTANDO TODO LO QUE PASO POR LA RED EN TODA LA SESION
        long now = System.currentTimeMillis();
        for (Dev d: s.devices.values()) {
            if (live.contains(d.ip)) continue;
            if (d.online) {
                d.online = false;
                d.offlineSince = now;
            } else if (d.offlineSince > 0 && now - d.offlineSince > OFFLINE_TTL_MS) {
                s.devices.remove(d.ip);
            }
        }
        updatedAt = now;
    }

    // ENRIQUECIMIENTO (fin del enrich): SOLO ACTUALIZA LOS CAMPOS RESUELTOS DE UN DISPOSITIVO YA SEMBRADO
    public void enrich(String cidr, String ip, String expectedMac, String name, String kindLabel, String vendor,
                       String hostname) {
        Sub s = subnets.get(cidr);
        if (s == null) return;
        Dev d = s.devices.get(ip);
        if (d == null) return;
        boolean currentMac = d.mac != null && !d.mac.isEmpty();
        boolean sourceMac = expectedMac != null && !expectedMac.isEmpty();
        if (currentMac != sourceMac || currentMac && !d.mac.equalsIgnoreCase(expectedMac)) return;
        if (name != null) d.name = name;
        if (kindLabel != null) d.kindLabel = kindLabel;
        if (vendor != null) d.vendor = vendor;
        // ESPEJO DEL ADOPTA-SIN-BORRAR DEL upsert: UN RESCAN QUE NO REANUNCIA EL NOMBRE NO LO BORRA
        if (hostname != null && !hostname.isEmpty()) d.hostname = hostname;
        updatedAt = System.currentTimeMillis();
    }

    /** Reconcilia una ronda completa de topologia: una red ausente dos rondas seguidas deja de pertenecer al reporte. */
    public void reconcile(Set<String> seenCidrs) {
        Set<String> seen = seenCidrs == null ? Set.of() : Set.copyOf(seenCidrs);
        for (String cidr: subnets.keySet()) {
            if (seen.contains(cidr)) {
                subnetMisses.remove(cidr);
                continue;
            }
            int misses = subnetMisses.merge(cidr, 1, Integer::sum);
            if (misses >= SUBNET_MISSES) {
                subnets.remove(cidr);
                subnetMisses.remove(cidr);
            }
        }
        subnetMisses.keySet().retainAll(subnets.keySet());
        updatedAt = System.currentTimeMillis();
    }

    public boolean isEmpty() { return subnets.isEmpty(); }

    public long updatedAt() { return updatedAt; }

    // FOTO INMUTABLE PARA EL REPORTE: RECORRE EL MAPA CONCURRENTE (CONSISTENTE EN LO DEBIL) Y CONGELA CADA FILA
    public List<SubnetNode> snapshot() {
        List<Map.Entry<String, Sub>> entries = new ArrayList<>(subnets.entrySet());
        entries.sort(Comparator.comparingInt((Map.Entry<String, Sub> e) -> topologyOrder(e.getValue()))
                .thenComparingInt(e -> e.getValue().order)
                .thenComparing(Map.Entry::getKey));
        List<SubnetNode> out = new ArrayList<>(entries.size());
        for (Map.Entry<String, Sub> e: entries) {
            Sub s = e.getValue();
            List<TopologyDevice> devs = new ArrayList<>(s.devices.size());
            for (Dev d: s.devices.values()) {
                devs.add(new TopologyDevice(d.ip, d.mac, d.router, d.online, d.name, d.kindLabel, d.vendor,
                        d.v6.isEmpty() ? null : d.v6, d.v6Local.isEmpty() ? null : d.v6Local,
                        d.hostname.isEmpty() ? null : d.hostname, d.evidence));
            }
            devs.sort((first, second) -> IpTools.compareV4(first.ip(), second.ip()));
            out.add(new SubnetNode(e.getKey(), s.label, s.glyph, devs, s.coverage));
        }
        return out;
    }

    // EL REPORTE NO TIENE UN LIENZO DE RAMAS: PRIMARIO, DHCP SECUNDARIOS Y DESPUES LA RUTA AL ONT ES EL ORDEN MAS LEGIBLE
    private static int topologyOrder(Sub s) {
        if (s.layout == Topology.Layout.BRANCH) return 1;
        return switch (s.kind) {
            case PRIMARY_DHCP -> 0;
            case SECONDARY_ROUTER -> 1;
            case UPSTREAM_ROUTER -> 2;
            case ONT -> 3;
        };
    }
}
