package com.nexus.diagnosis.report;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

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
    public record TopoSeed(String ip, String mac, boolean router, String baseKind, String v6, String v6Local) {}

    // UN DISPOSITIVO QUE LLEVA ESTE TIEMPO SIN RESPONDER SE OLVIDA: SI NO, UNA RED CON DHCP ROTATIVO CRECE SIN FRENO
    private static final long OFFLINE_TTL_MS = 30 * 60_000L;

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

        Dev(String ip) { this.ip = ip; }
    }

    private static final class Sub {
        volatile String label = "";
        volatile String glyph = "";
        final Map<String, Dev> devices = new ConcurrentHashMap<>();
    }

    private final Map<String, Sub> subnets = new ConcurrentHashMap<>();
    private volatile long updatedAt;

    // UPSERT DE UNA SUBRED (addSubnet): CONSERVA EL ENRIQUECIMIENTO PREVIO Y MARCA OFFLINE LOS AUSENTES DEL RESCAN
    public void upsert(String cidr, String label, String glyph, List<TopoSeed> seeds) {
        Sub s = subnets.computeIfAbsent(cidr, k -> new Sub());
        s.label = label;
        s.glyph = glyph;
        Set<String> live = new HashSet<>();
        for (TopoSeed seed: seeds) {
            live.add(seed.ip());
            Dev d = s.devices.computeIfAbsent(seed.ip(), Dev::new);
            d.mac = seed.mac() == null ? "" : seed.mac();
            d.router = seed.router();
            d.online = true;
            d.offlineSince = 0;
            if (d.kindLabel == null) d.kindLabel = seed.baseKind();
            if (d.name == null) d.name = seed.ip();
            // ESPEJO DE adoptFacts: LAS IPv6 DEL NDP SE ADOPTAN CUANDO LLEGAN, SIN BORRARSE EN UN RESCAN SIN NDP
            if (d.v6.isEmpty() && seed.v6() != null && !seed.v6().isEmpty()) d.v6 = seed.v6();
            if (d.v6Local.isEmpty() && seed.v6Local() != null && !seed.v6Local().isEmpty()) d.v6Local = seed.v6Local();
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
    public void enrich(String cidr, String ip, String name, String kindLabel, String vendor, String hostname) {
        Sub s = subnets.get(cidr);
        if (s == null) return;
        Dev d = s.devices.get(ip);
        if (d == null) return;
        if (name != null) d.name = name;
        if (kindLabel != null) d.kindLabel = kindLabel;
        if (vendor != null) d.vendor = vendor;
        // ESPEJO DEL ADOPTA-SIN-BORRAR DEL upsert: UN RESCAN QUE NO REANUNCIA EL NOMBRE NO LO BORRA
        if (hostname != null && !hostname.isEmpty()) d.hostname = hostname;
        updatedAt = System.currentTimeMillis();
    }

    public boolean isEmpty() { return subnets.isEmpty(); }

    public long updatedAt() { return updatedAt; }

    // FOTO INMUTABLE PARA EL REPORTE: RECORRE EL MAPA CONCURRENTE (CONSISTENTE EN LO DEBIL) Y CONGELA CADA FILA
    public List<SubnetNode> snapshot() {
        List<SubnetNode> out = new ArrayList<>(subnets.size());
        for (Map.Entry<String, Sub> e: subnets.entrySet()) {
            Sub s = e.getValue();
            List<TopologyDevice> devs = new ArrayList<>(s.devices.size());
            for (Dev d: s.devices.values()) {
                devs.add(new TopologyDevice(d.ip, d.mac, d.router, d.online, d.name, d.kindLabel, d.vendor,
                        d.v6.isEmpty() ? null : d.v6, d.v6Local.isEmpty() ? null : d.v6Local,
                        d.hostname.isEmpty() ? null : d.hostname));
            }
            out.add(new SubnetNode(e.getKey(), s.label, s.glyph, devs));
        }
        return out;
    }
}
