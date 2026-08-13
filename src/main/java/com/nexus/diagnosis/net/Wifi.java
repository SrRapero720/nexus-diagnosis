package com.nexus.diagnosis.net;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/**
 * Radio y congestion Wi-Fi (§12) via wlanapi, sin privilegios de administrador. Toma de la interfaz WLAN la
 * conexion actual (SSID, BSSID, PHY, calidad de senal, tasas, autenticacion y cifrado) y la lista de BSS
 * visibles (BSSID, RSSI, canal y banda) para el analisis de congestion. Sin interfaz WLAN devuelve un estado
 * "sin wifi" en vez de fallar. Deriva el canal y la banda de la frecuencia central. No lanza procesos.
 */
@SuppressWarnings("restricted")
public final class Wifi {
    private static final Marker IT = MarkerManager.getMarker(Wifi.class.getSimpleName());

    private static final int WLAN_CLIENT_VERSION = 2;
    private static final int OPCODE_CURRENT_CONNECTION = 7;   // wlan_intf_opcode_current_connection
    private static final int DOT11_BSS_TYPE_ANY = 3;
    private static final int WLAN_STATE_CONNECTED = 1;        // wlan_interface_state_connected

    // WLAN_INTERFACE_INFO_LIST: NumItems@0, Index@4, filas@8. WLAN_INTERFACE_INFO x64 (532): Guid@0, State@528
    private static final long WLAN_LIST_ROWS = 8, IFINFO_SIZE = 532, OFF_IF_GUID = 0, OFF_IF_STATE = 528;
    // WLAN_CONNECTION_ATTRIBUTES x64 (604): isState@0, strProfileName@8; ASSOC@520 (SSIDlen@520, BSSID@560,
    // PHY@568, SignalQuality@576, RxRate@580, TxRate@584); SECURITY@588 (Auth@596, Cipher@600)
    private static final long OFF_C_STATE = 0, OFF_C_SSID_LEN = 520, OFF_C_BSSID = 560, OFF_C_PHY = 568,
            OFF_C_SIGNAL = 576, OFF_C_RXRATE = 580, OFF_C_TXRATE = 584, OFF_C_AUTH = 596, OFF_C_CIPHER = 600,
            CONN_SIZE = 604;
    // WLAN_BSS_LIST: TotalSize@0, NumItems@4, filas@8. WLAN_BSS_ENTRY x64 (360): SSID@0, BSSID@40, PHY@52,
    // lRssi@56 (LONG con signo, dBm), LinkQuality@60, ChCenterFrequency@92 (ULONG, kHz)
    private static final long BSS_LIST_ROWS = 8, BSS_ENTRY_SIZE = 360, OFF_B_SSID_LEN = 0, OFF_B_BSSID = 40,
            OFF_B_RSSI = 56, OFF_B_FREQ = 92;

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor OPEN = FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor ENUM = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor QUERY = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor BSS = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FREE = FunctionDescriptor.ofVoid(ADDRESS);
        public static final FunctionDescriptor CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle WLAN_OPEN, WLAN_ENUM, WLAN_QUERY, WLAN_BSS, WLAN_FREE, WLAN_CLOSE;
    private static final WifiState NONE = new WifiState(false, false, null, List.of());

    static {
        MethodHandle open = null, en9 = null, query = null, bss = null, free = null, close = null;
        try {
            SymbolLookup w = SymbolLookup.libraryLookup("wlanapi.dll", Arena.global());
            open = LINKER.downcallHandle(w.findOrThrow("WlanOpenHandle"), Desc.OPEN);
            en9 = LINKER.downcallHandle(w.findOrThrow("WlanEnumInterfaces"), Desc.ENUM);
            query = LINKER.downcallHandle(w.findOrThrow("WlanQueryInterface"), Desc.QUERY);
            bss = LINKER.downcallHandle(w.findOrThrow("WlanGetNetworkBssList"), Desc.BSS);
            free = LINKER.downcallHandle(w.findOrThrow("WlanFreeMemory"), Desc.FREE);
            close = LINKER.downcallHandle(w.findOrThrow("WlanCloseHandle"), Desc.CLOSE);
            LOGGER.info(IT, "Native wlanapi bound (WlanOpenHandle, WlanEnumInterfaces, WlanQueryInterface, WlanGetNetworkBssList)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native wlanapi unavailable: {}", t.toString());
        }
        WLAN_OPEN = open;
        WLAN_ENUM = en9;
        WLAN_QUERY = query;
        WLAN_BSS = bss;
        WLAN_FREE = free;
        WLAN_CLOSE = close;
    }

    private Wifi() {}

    /** Conexion Wi-Fi actual: SSID, BSSID, PHY, calidad de senal (0-100), tasas rx/tx (kbps), seguridad y canal/banda. */
    public record WifiLink(String ssid, String bssid, String phy, int signalPct, long rxKbps, long txKbps,
                           String auth, String cipher, int channel, String band) {}

    /** Un BSS visible en el escaneo: SSID, BSSID, RSSI (dBm), canal y banda; base del analisis de congestion. */
    public record WifiScan(String ssid, String bssid, int rssiDbm, int channel, String band) {}

    /**
     * Estado del radio Wi-Fi: si hay interfaz WLAN, si esta conectada, la conexion actual (o null) y los BSS
     * visibles. Los metodos de congestion resumen la ocupacion de canal a partir del escaneo.
     */
    public record WifiState(boolean present, boolean connected, WifiLink link, List<WifiScan> scan) {
        // HISTOGRAMA CANAL -> NUMERO DE APs VISIBLES: BASE DE LA VISTA DE CONGESTION
        public Map<Integer, Integer> channelLoad() {
            Map<Integer, Integer> m = new TreeMap<>();
            for (WifiScan s: scan) if (s.channel() > 0) m.merge(s.channel(), 1, Integer::sum);
            return m;
        }

        // APs QUE COMPARTEN UN CANAL (CO-CANAL): CUANTO MAYOR, MAS CONTENCION EN ESE CANAL
        public int coChannel(int channel) {
            int n = 0;
            for (WifiScan s: scan) if (s.channel() == channel) n++;
            return n;
        }

        // APs EN 2.4GHz FUERA DE 1/6/11: LOS QUE SE SOLAPAN Y ENSUCIAN LA BANDA
        public int overlap24() {
            int n = 0;
            for (WifiScan s: scan) {
                if ("2.4 GHz".equals(s.band()) && s.channel() != 1 && s.channel() != 6 && s.channel() != 11) n++;
            }
            return n;
        }
    }

    /** Indica si el binding contra wlanapi quedo enlazado y las consultas son invocables. */
    public static boolean available() {
        return WLAN_OPEN != null && WLAN_ENUM != null;
    }

    // ESTADO DEL RADIO: ABRE wlanapi, LEE LA PRIMERA INTERFAZ WLAN Y SU CONEXION + ESCANEO. GRACEFUL SIN WIFI
    public static WifiState capture() {
        if (WLAN_OPEN == null) return NONE;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment hOut = ar.allocate(ADDRESS);
            MemorySegment negOut = ar.allocate(JAVA_INT);
            int rc;
            try {
                rc = (int) WLAN_OPEN.invokeExact(WLAN_CLIENT_VERSION, MemorySegment.NULL, negOut, hOut);
            } catch (Throwable t) {
                throw new IllegalStateException("WlanOpenHandle failed", t);
            }
            // wlansvc PARADO / SIN PERMISO: SE INFORMA "sin wifi" EN VEZ DE FALLAR
            if (rc != 0) {
                LOGGER.warn(IT, "WlanOpenHandle rc={}", rc);
                return NONE;
            }
            MemorySegment handle = hOut.get(ADDRESS, 0);
            try {
                return readState(ar, handle);
            } finally {
                close(handle);
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "wifi capture failed", e);
            return NONE;
        }
    }

    // ===================== HELPERS NATIVOS =====================

    // ENUMERA INTERFACES WLAN Y ARMA EL ESTADO A PARTIR DE LA PRIMERA (BASTA UNA EN ESTA MAQUINA)
    private static WifiState readState(Arena ar, MemorySegment handle) {
        MemorySegment listOut = ar.allocate(ADDRESS);
        int rc;
        try {
            rc = (int) WLAN_ENUM.invokeExact(handle, MemorySegment.NULL, listOut);
        } catch (Throwable t) {
            throw new IllegalStateException("WlanEnumInterfaces failed", t);
        }
        if (rc != 0) return NONE;
        MemorySegment listAddr = listOut.get(ADDRESS, 0);
        if (listAddr.address() == 0) return NONE;
        int num = listAddr.reinterpret(WLAN_LIST_ROWS).get(JAVA_INT, 0);
        if (num <= 0) {
            freeMem(listAddr);
            return NONE;
        }
        // GUID E ESTADO DE LA PRIMERA INTERFAZ; SE COPIA EL GUID ANTES DE LIBERAR LA LISTA
        MemorySegment info = listAddr.reinterpret(WLAN_LIST_ROWS + IFINFO_SIZE);
        MemorySegment guid = ar.allocate(16);
        MemorySegment.copy(info, WLAN_LIST_ROWS + OFF_IF_GUID, guid, 0, 16);
        freeMem(listAddr);

        List<WifiScan> scan = bssList(ar, handle, guid);
        WifiLink link = connection(ar, handle, guid, scan);
        return new WifiState(true, link != null, link, scan);
    }

    // CONEXION ACTUAL (opcode current_connection); null SI NO ESTA CONECTADA. CRUZA EL BSSID CON EL ESCANEO POR EL CANAL
    private static WifiLink connection(Arena ar, MemorySegment handle, MemorySegment guid, List<WifiScan> scan) {
        MemorySegment sizeOut = ar.allocate(JAVA_INT);
        MemorySegment dataOut = ar.allocate(ADDRESS);
        int rc;
        try {
            rc = (int) WLAN_QUERY.invokeExact(handle, guid, OPCODE_CURRENT_CONNECTION,
                    MemorySegment.NULL, sizeOut, dataOut, MemorySegment.NULL);
        } catch (Throwable t) {
            return null;
        }
        if (rc != 0) return null;   // ERROR_INVALID_STATE: NO CONECTADA
        MemorySegment dataAddr = dataOut.get(ADDRESS, 0);
        if (dataAddr.address() == 0) return null;
        MemorySegment ca = dataAddr.reinterpret(CONN_SIZE);
        try {
            if (ca.get(JAVA_INT, OFF_C_STATE) != WLAN_STATE_CONNECTED) return null;
            String bssid = mac6(ca, OFF_C_BSSID);
            long rx = Integer.toUnsignedLong(ca.get(JAVA_INT, OFF_C_RXRATE));
            long tx = Integer.toUnsignedLong(ca.get(JAVA_INT, OFF_C_TXRATE));
            // current_connection NO TRAE LA FRECUENCIA: EL CANAL/BANDA SE TOMAN DEL BSS DE ESTE MISMO BSSID
            int channel = 0;
            String band = "";
            for (WifiScan s: scan) {
                if (s.bssid().equals(bssid)) {
                    channel = s.channel();
                    band = s.band();
                    break;
                }
            }
            return new WifiLink(ssidAt(ca, OFF_C_SSID_LEN), bssid, phyName(ca.get(JAVA_INT, OFF_C_PHY)),
                    ca.get(JAVA_INT, OFF_C_SIGNAL), rx, tx, authName(ca.get(JAVA_INT, OFF_C_AUTH)),
                    cipherName(ca.get(JAVA_INT, OFF_C_CIPHER)), channel, band);
        } finally {
            freeMem(dataAddr);
        }
    }

    // BSS VISIBLES: RECORRE EL ARRAY DE ENTRADAS FIJAS Y SACA BSSID, RSSI Y CANAL/BANDA DE LA FRECUENCIA
    private static List<WifiScan> bssList(Arena ar, MemorySegment handle, MemorySegment guid) {
        List<WifiScan> out = new ArrayList<>();
        if (WLAN_BSS == null) return out;
        MemorySegment listOut = ar.allocate(ADDRESS);
        int rc;
        try {
            rc = (int) WLAN_BSS.invokeExact(handle, guid, MemorySegment.NULL, DOT11_BSS_TYPE_ANY, 0, MemorySegment.NULL, listOut);
        } catch (Throwable t) {
            return out;
        }
        if (rc != 0) return out;   // SIN ESCANEO RECIENTE / RADIO APAGADO
        MemorySegment listAddr = listOut.get(ADDRESS, 0);
        if (listAddr.address() == 0) return out;
        try {
            MemorySegment hdr = listAddr.reinterpret(BSS_LIST_ROWS);
            int total = hdr.get(JAVA_INT, 0);
            int num = hdr.get(JAVA_INT, 4);
            if (num <= 0) return out;
            MemorySegment blob = listAddr.reinterpret(BSS_LIST_ROWS + (long) num * BSS_ENTRY_SIZE);
            // AUTO-VALIDACION: dwTotalSize DEBE CUBRIR AL MENOS LA CABECERA MAS LAS num ENTRADAS FIJAS
            if (total < BSS_LIST_ROWS + (long) num * BSS_ENTRY_SIZE) {
                LOGGER.warn(IT, "WLAN_BSS_LIST total={} < header+{}*{} — layout mismatch", total, num, BSS_ENTRY_SIZE);
            }
            for (int i = 0; i < num; i++) {
                MemorySegment e = blob.asSlice(BSS_LIST_ROWS + (long) i * BSS_ENTRY_SIZE, BSS_ENTRY_SIZE);
                int khz = e.get(JAVA_INT, OFF_B_FREQ);
                out.add(new WifiScan(ssidAt(e, OFF_B_SSID_LEN), mac6(e, OFF_B_BSSID),
                        e.get(JAVA_INT, OFF_B_RSSI), channelFromKhz(khz), bandFromKhz(khz)));
            }
        } finally {
            freeMem(listAddr);
        }
        return out;
    }

    // ===================== CONVERSIONES PURAS =====================

    /** Canal Wi-Fi a partir de la frecuencia central en kHz (2.4GHz, 5GHz y 6GHz); 0 si no cae en ninguna banda. */
    public static int channelFromKhz(int khz) {
        if (khz == 2484000) return 14;
        if (khz >= 2412000 && khz < 2484000) return (khz - 2412000) / 5000 + 1;
        if (khz >= 3000000 && khz < 5925000) return (khz - 5000000) / 5000;
        if (khz >= 5925000) return (khz - 5950000) / 5000 + 1;
        return 0;
    }

    /** Banda Wi-Fi a partir de la frecuencia central en kHz. */
    public static String bandFromKhz(int khz) {
        if (khz > 0 && khz < 3000000) return "2.4 GHz";
        if (khz >= 3000000 && khz < 5925000) return "5 GHz";
        if (khz >= 5925000) return "6 GHz";
        return "";
    }

    // DOT11_PHY_TYPE -> NOMBRE 802.11 LEGIBLE
    private static String phyName(int t) {
        return switch (t) {
            case 1 -> "FHSS";
            case 2 -> "DSSS";
            case 3 -> "IR";
            case 4 -> "802.11a";
            case 5 -> "802.11b";
            case 6 -> "802.11g";
            case 7 -> "802.11n";
            case 8 -> "802.11ac";
            case 9 -> "802.11ad";
            case 10 -> "802.11ax";
            case 11 -> "802.11be";
            default -> "PHY " + t;
        };
    }

    // DOT11_AUTH_ALGORITHM -> NOMBRE DE AUTENTICACION
    private static String authName(int a) {
        return switch (a) {
            case 1 -> "Open";
            case 2 -> "Shared";
            case 3 -> "WPA";
            case 4 -> "WPA-PSK";
            case 5 -> "WPA-None";
            case 6 -> "WPA2-Enterprise";
            case 7 -> "WPA2-PSK";
            case 8 -> "WPA3-Enterprise-192";
            case 9 -> "WPA3-SAE";
            case 10 -> "OWE";
            case 11 -> "WPA3-Enterprise";
            default -> "Auth " + a;
        };
    }

    // DOT11_CIPHER_ALGORITHM -> NOMBRE DE CIFRADO
    private static String cipherName(int c) {
        return switch (c) {
            case 0x00 -> "None";
            case 0x01 -> "WEP-40";
            case 0x02 -> "TKIP";
            case 0x04 -> "CCMP (AES)";
            case 0x05 -> "WEP-104";
            case 0x06 -> "BIP";
            case 0x08 -> "GCMP";
            case 0x09 -> "GCMP-256";
            case 0x0a -> "CCMP-256";
            case 0x100 -> "Use group";
            case 0x101 -> "WEP";
            default -> "Cipher 0x" + Integer.toHexString(c);
        };
    }

    // SSID EMBEBIDO (DOT11_SSID): ULONG longitud EN lenOff, HASTA 32 BYTES DE ucSSID EN lenOff+4, COMO UTF-8
    private static String ssidAt(MemorySegment seg, long lenOff) {
        int len = seg.get(JAVA_INT, lenOff);
        if (len < 0) len = 0;
        if (len > 32) len = 32;
        byte[] b = new byte[len];
        MemorySegment.copy(seg, JAVA_BYTE, lenOff + 4, b, 0, len);
        return new String(b, StandardCharsets.UTF_8);
    }

    // BSSID (6 BYTES) COMO AA:BB:CC:DD:EE:FF
    private static String mac6(MemorySegment seg, long off) {
        StringBuilder b = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0) b.append(':');
            int v = seg.get(JAVA_BYTE, off + i) & 0xFF;
            b.append(Character.forDigit(v >>> 4, 16)).append(Character.forDigit(v & 0xF, 16));
        }
        return b.toString().toUpperCase();
    }

    private static void freeMem(MemorySegment p) {
        try {
            WLAN_FREE.invokeExact(p);
        } catch (Throwable t) {
            LOGGER.debug(IT, "WlanFreeMemory failed", t);
        }
    }

    private static void close(MemorySegment handle) {
        try {
            int ignored = (int) WLAN_CLOSE.invokeExact(handle, MemorySegment.NULL);
        } catch (Throwable t) {
            LOGGER.debug(IT, "WlanCloseHandle failed", t);
        }
    }
}
