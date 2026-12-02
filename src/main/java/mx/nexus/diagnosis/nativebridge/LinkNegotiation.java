package mx.nexus.diagnosis.nativebridge;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Enlace negociado de cada adaptador según MSFT_NetAdapter (ROOT\StandardCimv2): velocidad, dúplex y estado del medio,
 * más el ajuste configurado *SpeedDuplex de MSFT_NetAdapterAdvancedPropertySettingData. Solo lectura y sin elevación.
 */
public final class LinkNegotiation {
    private static final Marker IT = MarkerManager.getMarker(LinkNegotiation.class.getSimpleName());
    private static final String NAMESPACE = "ROOT\\StandardCimv2", KEYWORD = "*SpeedDuplex";
    private static final long TIMEOUT_MS = 15_000, QUERY_NANOS = 10_000_000_000L;
    private static final String ADAPTERS = "SELECT Name, InterfaceIndex, InterfaceGuid, InterfaceDescription, MediaConnectState,"
            + " MediaDuplexState, FullDuplex, Speed, ReceiveLinkSpeed, TransmitLinkSpeed, NdisPhysicalMedium, HardwareInterface,"
            + " Virtual FROM MSFT_NetAdapter";
    private static final String ADVANCED = "SELECT Name, RegistryValue, DisplayValue, ValidRegistryValues, ValidDisplayValues"
            + " FROM MSFT_NetAdapterAdvancedPropertySettingData WHERE RegistryKeyword = '" + KEYWORD + "'";
    // NET_IF_MEDIA_DUPLEX_STATE (ifdef.h): 0 DESCONOCIDO, 1 HALF, 2 FULL
    /** Dúplex negociado desconocido. */
    public static final int DUPLEX_UNKNOWN = 0;
    /** Dúplex negociado half. */
    public static final int DUPLEX_HALF = 1;
    /** Dúplex negociado full. */
    public static final int DUPLEX_FULL = 2;

    private static volatile boolean failedWarned;

    /**
     * Enlace de un adaptador: índice y GUID de interfaz, alias, estado del medio (1 conectado, 2 desconectado), dúplex
     * ({@link #DUPLEX_HALF}, {@link #DUPLEX_FULL}), velocidades en bps (-1 sin dato), medio físico NDIS (14 Ethernet,
     * 9 Wi-Fi) y el ajuste *SpeedDuplex (null si el controlador no lo publica).
     */
    public record Link(int ifIndex, String guid, String name, String description, int mediaConnectState, int duplex,
                       long speed, long receiveSpeed, long transmitSpeed, int physicalMedium, boolean hardware, boolean virtual,
                       SpeedDuplex speedDuplex) {}

    /** Ajuste *SpeedDuplex: código configurado ("0" es negociación automática), su texto y las opciones válidas. */
    public record SpeedDuplex(String value, String display, List<String> values, List<String> displays) {
        public SpeedDuplex {
            values = List.copyOf(values);
            displays = List.copyOf(displays);
        }
    }

    private LinkNegotiation() {}

    /** Lee todos los adaptadores visibles en una sola visita al apartamento COM. Vacía si WMI falla. */
    public static List<Link> read() {
        try {
            return Com.run(TIMEOUT_MS, scope -> {
                final MemorySegment services = Wmi.connect(scope, NAMESPACE);
                final long deadline = System.nanoTime() + QUERY_NANOS;
                final Map<String, SpeedDuplex> configured = new HashMap<>();
                // UN CONTROLADOR SIN LA PALABRA CLAVE NO ROMPE LA LECTURA DEL ENLACE
                try {
                    for (final Wmi.Instance row: Wmi.query(scope, services, ADVANCED, deadline)) {
                        if (!(row.get("Name") instanceof String alias)) continue;
                        configured.put(alias.toLowerCase(Locale.ROOT), new SpeedDuplex(first(row.get("RegistryValue")),
                                row.get("DisplayValue") instanceof String display ? display : "",
                                strings(row.get("ValidRegistryValues")), strings(row.get("ValidDisplayValues"))));
                    }
                } catch (IOException e) {
                    LOGGER.debug(IT, "{} query failed", KEYWORD, e);
                }
                final List<Link> out = new ArrayList<>();
                for (final Wmi.Instance row: Wmi.query(scope, services, ADAPTERS, deadline)) {
                    final String name = row.get("Name") instanceof String alias ? alias : "";
                    final int duplex = (int) number(row.get("MediaDuplexState"), DUPLEX_UNKNOWN);
                    // SIN MediaDuplexState QUEDA EL BOOLEANO FullDuplex
                    final int resolved = duplex != DUPLEX_UNKNOWN ? duplex
                            : row.get("FullDuplex") instanceof Boolean full ? (full ? DUPLEX_FULL : DUPLEX_HALF) : DUPLEX_UNKNOWN;
                    out.add(new Link((int) number(row.get("InterfaceIndex"), 0), row.get("InterfaceGuid") instanceof String guid ? guid : "",
                            name, row.get("InterfaceDescription") instanceof String description ? description : "",
                            (int) number(row.get("MediaConnectState"), 0), resolved, number(row.get("Speed"), -1),
                            number(row.get("ReceiveLinkSpeed"), -1), number(row.get("TransmitLinkSpeed"), -1),
                            (int) number(row.get("NdisPhysicalMedium"), 0), Boolean.TRUE.equals(row.get("HardwareInterface")),
                            Boolean.TRUE.equals(row.get("Virtual")), configured.get(name.toLowerCase(Locale.ROOT))));
                }
                return out;
            });
        } catch (IOException | RuntimeException e) {
            if (!failedWarned) {
                failedWarned = true;
                LOGGER.warn(IT, "MSFT_NetAdapter link read failed", e);
            }
            return List.of();
        }
    }

    private static long number(final Object value, final long fallback) {
        return value instanceof Number number ? number.longValue() : fallback;
    }

    private static String first(final Object value) {
        final List<String> values = strings(value);
        return values.isEmpty() ? "" : values.getFirst();
    }

    private static List<String> strings(final Object value) {
        if (value instanceof String text) return List.of(text);
        final List<String> out = new ArrayList<>();
        if (value instanceof List<?> items) for (final Object item: items) if (item instanceof String text) out.add(text);
        return out;
    }
}
