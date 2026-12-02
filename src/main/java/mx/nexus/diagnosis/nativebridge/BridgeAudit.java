package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.Adapter;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/** Audita el puente de Windows y los reenvíos entre interfaces, la doble conexión sola no se declara bucle. */
public final class BridgeAudit {
    private static final Marker IT = MarkerManager.getMarker(BridgeAudit.class.getSimpleName());
    private static final int IF_BRIDGE = 209, MAX_OUTPUT = 32 * 1024, MAX_ITEMS = 32, MAX_LISTED = 16, MAX_TEXT = 1024;
    // HNetCfg.HNetShare (NetSharingManager) Y SUS INTERFACES; NCCF_BRIDGED Y NCM_BRIDGE SEGUN netcon.h
    private static final String CLSID_SHARING = "5c63c1ad-3956-4ff8-8486-40034758315b", IID_SHARING = "c08956b7-1cd3-11d1-b1c5-00805fc1270e",
            IID_CONNECTION = "c08956a1-1cd3-11d1-b1c5-00805fc1270e", IID_ENUM_VARIANT = "00020404-0000-0000-c000-000000000046";
    private static final int NCCF_BRIDGED = 0x200, NCM_BRIDGE = 7, AF_INET6 = 23;
    private static final long CONNECTIONS_MS = 12_000;

    private BridgeAudit() {}

    /** Veredicto de la auditoría de puente y reenvío. */
    public enum Verdict {CLEAN, DUAL_NO_RELAY, BRIDGE_PRESENT, BRIDGE_RISK, ROUTING_ACTIVE, UNKNOWN}

    /** Resultado de la auditoría de puente con su veredicto y los adaptadores involucrados. Las banderas measured separan un cero real de una API que no pudo consultarse. */
    public record Audit(Verdict verdict, boolean ethernetActive, boolean wifiActive, boolean sameSubnet,
                        boolean bridgeMeasured, boolean bridgePresent, boolean sharingMeasured, boolean sharingEnabled,
                        boolean forwardingMeasured, boolean forwardingEnabled, List<String> ethernet,
                        List<String> wifi, List<String> bridges, List<String> sharedConnections,
                        List<String> forwardingInterfaces, String reason) {
        /** Normaliza el veredicto nulo y copia las listas. */
        public Audit {
            verdict = verdict == null ? Verdict.UNKNOWN : verdict;
            ethernet = copy(ethernet);
            wifi = copy(wifi);
            bridges = copy(bridges);
            sharedConnections = copy(sharedConnections);
            forwardingInterfaces = copy(forwardingInterfaces);
            reason = bounded(reason);
        }
    }

    record Raw(boolean bridgeMeasured, List<String> bridges, String bridgeError,
               boolean sharingMeasured, List<String> shared, String sharingError,
               boolean forwardingMeasured, List<String> forwarding, String forwardingError) {}

    // SE EJECUTA EN EL PROCESO ELEVADO DEL DIAGNOSTICO PROFUNDO SOBRE LA FOTO DE ADAPTADORES QUE ESTE YA TOMO; SIN
    // ELEVACION NINGUNA SUPERFICIE CUENTA COMO MEDIDA
    public static Audit capture(Adapter.Snapshot snapshot) {
        if (!Privilege.elevated()) return assess(snapshot, new Raw(false, List.of(), "Proceso sin elevación",
                false, List.of(), "Proceso sin elevación", false, List.of(), "Proceso sin elevación"));
        return assess(snapshot, raw());
    }

    // PUENTE E ICS SALEN DE LAS CONEXIONES DE HNetCfg (NCCF_BRIDGED, NCM_BRIDGE Y INetSharingConfiguration);
    // EL REENVIO, DE ForwardingEnabled EN LA TABLA DE INTERFACES IP. CADA SUPERFICIE CONSERVA SU PROPIO FALLO
    static Raw raw() {
        Raw connections;
        try {
            connections = Com.run(CONNECTIONS_MS, BridgeAudit::connections);
        } catch (IOException | RuntimeException e) {
            LOGGER.warn(IT, "bridge/ICS audit failed: {}", e.getMessage());
            connections = new Raw(false, List.of(), bounded(e.getMessage()), false, List.of(), bounded(e.getMessage()),
                    false, List.of(), "");
        }
        // LIMITE: GetIpInterfaceTable SOLO ENUMERA EL COMPARTIMENTO PREDETERMINADO; OTROS COMPARTIMENTOS NO SE AUDITAN
        List<Iphlp.IfRow> rows = Iphlp.forwarding();
        if (rows == null) return new Raw(connections.bridgeMeasured(), connections.bridges(), connections.bridgeError(),
                connections.sharingMeasured(), connections.shared(), connections.sharingError(),
                false, List.of(), "GetIpInterfaceTable no pudo consultarse");
        Map<Integer, String> aliases = new HashMap<>();
        for (Iphlp.IfStats stats: Iphlp.ifStats()) aliases.put(stats.ifIndex(), stats.alias());
        // ifIndex 1 ES EL LOOPBACK; LA LISTA VA ORDENADA Y SIN DUPLICADOS SIN DISTINGUIR MAYUSCULAS
        Set<String> forwarding = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (Iphlp.IfRow row: rows) if (row.ifIndex() != 1)
            forwarding.add(aliases.getOrDefault(row.ifIndex(), "Interfaz " + row.ifIndex()) + " [if=" + row.ifIndex() + ", "
                    + (row.family() == AF_INET6 ? "IPv6" : "IPv4") + "]");
        return new Raw(connections.bridgeMeasured(), connections.bridges(), connections.bridgeError(),
                connections.sharingMeasured(), connections.shared(), connections.sharingError(),
                true, forwarding.stream().limit(MAX_ITEMS).toList(), "");
    }

    // RECORRE INetSharingManager.EnumEveryConnection: CADA CONEXION APORTA SUS CARACTERISTICAS NCCF (PUENTE) Y SU
    // CONFIGURACION DE ICS. UNA CONEXION ILEGIBLE DEJA AMBAS SUPERFICIES SIN MEDIR, NUNCA COMO LIMPIAS
    private static Raw connections(Com.Scope scope) throws IOException {
        MemorySegment manager = scope.create(CLSID_SHARING, IID_SHARING);
        MemorySegment collection = scope.object(manager, 11, Com.Desc.PTR, "INetSharingManager.EnumEveryConnection");
        MemorySegment enumerator = scope.query(scope.object(collection, 7, Com.Desc.PTR, "get__NewEnum"), IID_ENUM_VARIANT);
        List<String> bridges = new ArrayList<>(), shared = new ArrayList<>();
        int total = 0, failed = 0;
        MemorySegment variant = scope.variant(), fetched = scope.arena().allocate(JAVA_INT);
        while (true) {
            int hr = Com.call(enumerator, 3, Com.Desc.VARIANT_NEXT, 1, variant, fetched);
            Com.check(hr, "IEnumVARIANT.Next");
            // S_FALSE (1) SIN ELEMENTO MARCA EL FINAL DE LA COLECCION
            if (hr != 0 || fetched.get(JAVA_INT, 0) == 0) break;
            total++;
            try (Com.Scope connection = new Com.Scope()) {
                if (!(Com.read(variant) instanceof MemorySegment unknown) || unknown.address() == 0) throw new IOException("Connection without interface");
                MemorySegment net = connection.query(unknown, IID_CONNECTION);
                MemorySegment props = connection.object(manager, 12, Com.Desc.PTR_PTR, "NetConnectionProps", net);
                String label = bounded(connection.text(props, 8, "INetConnectionProps.Name")) + " ["
                        + bounded(connection.text(props, 7, "INetConnectionProps.Guid")) + "]";
                int characteristics = connection.number(props, 12, "INetConnectionProps.Characteristics");
                if ((characteristics & NCCF_BRIDGED) != 0 || connection.number(props, 11, "INetConnectionProps.MediaType") == NCM_BRIDGE)
                    if (bridges.size() < MAX_LISTED) bridges.add(label);
                MemorySegment config = connection.object(manager, 10, Com.Desc.PTR_PTR, "INetSharingConfigurationForINetConnection", net);
                if (connection.number(config, 7, "INetSharingConfiguration.SharingEnabled") != 0 && shared.size() < MAX_LISTED)
                    shared.add(label + " tipo=" + connection.number(config, 8, "INetSharingConfiguration.SharingConnectionType"));
            } catch (IOException | RuntimeException e) {
                failed++;
                LOGGER.debug(IT, "connection {} unreadable: {}", total, e.getMessage());
            } finally {
                Com.clear(variant);
            }
        }
        String error = failed == 0 ? "" : failed + " de " + total + " conexiones no pudieron consultarse";
        return new Raw(failed == 0, bridges, error, failed == 0, shared, error, false, List.of(), "");
    }

    // CLASIFICACION PURA: UN PUENTE ACTIVO CON AMBOS MEDIOS ES RIESGO L2; ICS/ROUTING SOLO ES REENVIO L3.
    static Audit assess(Adapter.Snapshot snapshot, Raw raw) {
        List<String> ethernet = new ArrayList<>(), wifi = new ArrayList<>(), bridges = new ArrayList<>(raw.bridges());
        List<Adapter> ethernetNics = new ArrayList<>(), wifiNics = new ArrayList<>();
        boolean adaptersMeasured = snapshot != null && snapshot.nics() != null && !snapshot.nics().isEmpty();
        if (adaptersMeasured) for (Adapter nic: snapshot.nics()) {
            if (nic == null || !nic.up() || nic.unicastV4().isEmpty() && nic.unicastV6().isEmpty()) continue;
            String name = nic.friendly() == null || nic.friendly().isBlank() ? nic.description() : nic.friendly();
            if (name == null || name.isBlank()) name = "Interfaz " + nic.ifIndex();
            String label = bounded(name) + " [if=" + nic.ifIndex() + ", " + bounded(nic.guid()) + "]";
            if (nic.category() == Adapter.Category.ETHERNET) {
                ethernet.add(label);
                ethernetNics.add(nic);
            } else if (nic.category() == Adapter.Category.WIFI) {
                wifi.add(label);
                wifiNics.add(nic);
            }
            if (nic.ifType() == IF_BRIDGE && !bridges.contains(label)) bridges.add(label);
        }
        boolean ethernetActive = !ethernet.isEmpty(), wifiActive = !wifi.isEmpty();
        // MISMA SUBRED: ALGUNA IPV4 ETHERNET Y ALGUNA WI-FI COMPARTEN LONGITUD DE PREFIJO Y RED
        boolean sameSubnet = ethernetNics.stream().flatMap(nic -> nic.unicastV4().stream()).anyMatch(a -> wifiNics.stream()
                .flatMap(nic -> nic.unicastV4().stream())
                .anyMatch(b -> a.prefixLength() == b.prefixLength() && a.prefixLength() > 0 && a.network().contains(b.ip())));
        boolean bridgeMeasured = raw.bridgeMeasured() || adaptersMeasured;
        boolean bridgePresent = !bridges.isEmpty();
        boolean sharingEnabled = !raw.shared().isEmpty();
        boolean forwardingEnabled = !raw.forwarding().isEmpty();
        boolean dual = ethernetActive && wifiActive;
        Verdict verdict;
        if (bridgePresent && dual) verdict = Verdict.BRIDGE_RISK;
        else if (bridgePresent) verdict = Verdict.BRIDGE_PRESENT;
        else if (sharingEnabled || forwardingEnabled) verdict = Verdict.ROUTING_ACTIVE;
        else if (!adaptersMeasured || !bridgeMeasured || !raw.sharingMeasured() || !raw.forwardingMeasured())
            verdict = Verdict.UNKNOWN;
        else if (dual) verdict = Verdict.DUAL_NO_RELAY;
        else verdict = Verdict.CLEAN;
        String reason = evidence(verdict, sameSubnet, bridgeMeasured, raw.sharingMeasured(), raw.forwardingMeasured(), raw);
        List<String> details = new ArrayList<>();
        if (!ethernet.isEmpty()) details.add("Ethernet=" + String.join(", ", ethernet));
        if (!wifi.isEmpty()) details.add("Wi-Fi=" + String.join(", ", wifi));
        if (!bridges.isEmpty()) details.add("puente=" + String.join(", ", bridges));
        if (!raw.shared().isEmpty()) details.add("ICS=" + String.join(", ", raw.shared()));
        if (!raw.forwarding().isEmpty()) details.add("forwarding=" + String.join(", ", raw.forwarding()));
        if (!details.isEmpty()) reason += " · " + String.join(" · ", details);
        return new Audit(verdict, ethernetActive, wifiActive, sameSubnet, bridgeMeasured, bridgePresent,
                raw.sharingMeasured(), sharingEnabled, raw.forwardingMeasured(), forwardingEnabled,
                ethernet, wifi, bridges, raw.shared(), raw.forwarding(), reason);
    }

    private static String evidence(Verdict verdict, boolean sameSubnet, boolean bridgeMeasured,
                                   boolean sharingMeasured, boolean forwardingMeasured, Raw raw) {
        String base = switch (verdict) {
            case BRIDGE_RISK -> "Puente de Windows presente con Ethernet y Wi-Fi activos";
            case BRIDGE_PRESENT -> "Puente de Windows presente; no están activos ambos medios";
            case ROUTING_ACTIVE -> "Hay reenvío IP o conexión compartida; esto no demuestra un bucle L2";
            case DUAL_NO_RELAY -> "Ethernet y Wi-Fi activos" + (sameSubnet ? " en la misma subred" : "")
                    + ", sin puente ni reenvío detectados";
            case CLEAN -> "Sin puente, reenvío ni doble conexión Ethernet/Wi-Fi";
            case UNKNOWN -> "La auditoría no pudo verificar todas las superficies";
        };
        List<String> failures = new ArrayList<>();
        if (!bridgeMeasured) failures.add("bridge=" + bounded(raw.bridgeError()));
        if (!sharingMeasured) failures.add("ICS=" + bounded(raw.sharingError()));
        if (!forwardingMeasured) failures.add("forwarding=" + bounded(raw.forwardingError()));
        return failures.isEmpty() ? base : base + " · " + String.join(" · ", failures);
    }

    private static List<String> copy(List<String> values) {
        if (values == null || values.isEmpty()) return List.of();
        List<String> out = new ArrayList<>();
        for (String value: values) if (value != null && !value.isBlank() && out.size() < MAX_ITEMS) out.add(bounded(value));
        return List.copyOf(out);
    }

    private static String bounded(String value) {
        if (value == null) return "";
        String text = value.replace('\0', ' ').strip();
        return text.length() <= MAX_TEXT ? text : text.substring(0, MAX_TEXT);
    }
}
