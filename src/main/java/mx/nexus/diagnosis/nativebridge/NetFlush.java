package mx.nexus.diagnosis.nativebridge;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/** Vacía la caché DNS de Windows (dnsapi) y la tabla de vecinos ARP/NDP de una interfaz (iphlpapi), enlazando cada DLL por separado. */
@SuppressWarnings("restricted")
public final class NetFlush {
    private static final Marker IT = MarkerManager.getMarker(NetFlush.class.getSimpleName());
    // ADDRESS_FAMILY AF_UNSPEC: FlushIpNetTable2 VACIA IPv4 E IPv6 A LA VEZ
    private static final short AF_UNSPEC = 0;

    /** Descriptores FFM puros. Leerlos no carga DLL. */
    public static final class Desc {
        // BOOL DnsFlushResolverCache(VOID): EXPORTADA POR NOMBRE EN dnsapi.dll, SIN DECLARACION EN EL SDK
        public static final FunctionDescriptor DNS = FunctionDescriptor.of(JAVA_INT);
        // NETIO_STATUS FlushIpNetTable2(ADDRESS_FAMILY (USHORT), NET_IFINDEX)
        public static final FunctionDescriptor NEIGHBORS = FunctionDescriptor.of(JAVA_INT, JAVA_SHORT, JAVA_INT);

        private Desc() {}
    }

    private static final MethodHandle DNS, NEIGHBORS;

    static {
        Linker linker = Linker.nativeLinker();
        MethodHandle dns = null, neighbors = null;
        try {
            dns = linker.downcallHandle(SymbolLookup.libraryLookup("dnsapi.dll", Arena.global()).findOrThrow("DnsFlushResolverCache"), Desc.DNS);
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native DnsFlushResolverCache unavailable", t);
        }
        try {
            neighbors = linker.downcallHandle(SymbolLookup.libraryLookup("iphlpapi.dll", Arena.global()).findOrThrow("FlushIpNetTable2"),
                    Desc.NEIGHBORS);
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native FlushIpNetTable2 unavailable", t);
        }
        DNS = dns;
        NEIGHBORS = neighbors;
    }

    private NetFlush() {}

    /** Indica si las dos funciones de vaciado quedaron enlazadas. */
    public static boolean available() {
        return DNS != null && NEIGHBORS != null;
    }

    /** Vacía la caché DNS del servicio Dnscache. Devuelve 0 si Windows la vació, -1 si la rechazó y -2 sin la función. */
    public static int dns() {
        if (DNS == null) return -2;
        try {
            // EL BOOL NO DOCUMENTADO SOLO SE LEE COMO CERO O DISTINTO DE CERO
            return (int) DNS.invokeExact() != 0 ? 0 : -1;
        } catch (Throwable t) {
            LOGGER.warn(IT, "DnsFlushResolverCache failed", t);
            return -1;
        }
    }

    /** Vacía las entradas dinámicas ARP/NDP de la interfaz (0 vacía todas). Devuelve 0, el código Win32 o -2 sin la función. */
    public static int neighbors(int ifIndex) {
        if (NEIGHBORS == null) return -2;
        try {
            return (int) NEIGHBORS.invokeExact(AF_UNSPEC, ifIndex);
        } catch (Throwable t) {
            LOGGER.warn(IT, "FlushIpNetTable2 failed", t);
            return -1;
        }
    }
}
