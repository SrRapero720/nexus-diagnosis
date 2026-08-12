package com.nexus.diagnosis.net;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Lector minimo del formato MaxMind DB v2 (spec publica), suficiente para GeoLite2-ASN: localiza la seccion
 * de metadatos por su marcador, recorre el arbol binario de busqueda por los bits de la IP y decodifica el
 * mapa de datos leyendo solo los tipos que la base ASN usa (puntero, utf8, uint, mapa, arreglo). Sin depender
 * de la libreria de MaxMind ni de Jackson, para no ensuciar la imagen nativa.
 */
public final class Mmdb {
    private static final Marker IT = MarkerManager.getMarker(Mmdb.class.getSimpleName());
    // MARCADOR DE INICIO DE METADATOS: 0xAB 0xCD 0xEF + "MaxMind.com"
    private static final byte[] MARKER = {(byte) 0xAB, (byte) 0xCD, (byte) 0xEF,
            'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'};
    private static final int SEPARATOR = 16;

    private final byte[] data;
    private int nodeCount;
    private int recordSize;
    private int ipVersion;
    private int nodeBytes;
    private long searchTreeSize;
    // BASE DE PUNTEROS ACTIVA: EL INICIO DE METADATOS AL PARSEARLOS, LUEGO EL INICIO DE LA SECCION DE DATOS
    private long pointerBase;

    private Mmdb(byte[] data) {
        this.data = data;
    }

    /** Abre y valida el fichero {@code .mmdb}; devuelve null si no existe, no se lee o esta corrupto. */
    public static Mmdb open(Path file) {
        try {
            if (file == null || !Files.isReadable(file)) return null;
            Mmdb db = new Mmdb(Files.readAllBytes(file));
            db.parseMeta();
            LOGGER.debug(IT, "MMDB loaded: {} nodes, {}-bit records, IPv{}", db.nodeCount, db.recordSize, db.ipVersion);
            return db;
        } catch (Exception e) {
            LOGGER.debug(IT, "MMDB open failed for {}", file, e);
            return null;
        }
    }

    /**
     * Busca la IP (literal v4 o v6, sin DNS) y devuelve su ASN con la organizacion, o null si no hay registro
     * o el arbol no cubre la direccion. Un v4 en una base v6 se busca bajo ::/96, donde MaxMind guarda los v4.
     */
    public Asn lookup(String ip) {
        try {
            byte[] raw = InetAddress.getByName(strip(ip)).getAddress();
            byte[] key;
            if (raw.length == 4 && ipVersion == 6) {
                key = new byte[16];
                System.arraycopy(raw, 0, key, 12, 4);
            } else {
                key = raw;
            }
            int bits = key.length * 8;
            long node = 0;
            for (int i = 0; i < bits && node < nodeCount; i++) {
                int bit = (key[i >>> 3] >> (7 - (i & 7))) & 1;
                node = readRecord((int) node, bit);
            }
            if (node <= nodeCount) return null;   // == SIN DATOS, < RAMA INCOMPLETA (MALFORMADO)

            Object v = decode(new long[]{node - nodeCount + searchTreeSize});
            if (!(v instanceof Map<?, ?> m)) return null;
            Object num = m.get("autonomous_system_number");
            Object org = m.get("autonomous_system_organization");
            int number = num instanceof Long l ? l.intValue() : 0;
            String name = org instanceof String s ? s : null;
            return number == 0 && name == null ? null : new Asn(number, name, null, null);
        } catch (Exception e) {
            LOGGER.debug(IT, "MMDB lookup failed for {}", ip, e);
            return null;
        }
    }

    // ===================== METADATOS =====================

    // LOCALIZA EL MARCADOR (ULTIMA APARICION) Y DECODIFICA EL MAPA DE METADATOS; LANZA SI FALTA O ES INVALIDO
    private void parseMeta() {
        int at = -1;
        for (int i = data.length - MARKER.length; i >= 0; i--) {
            if (match(i)) { at = i; break; }
        }
        if (at < 0) throw new IllegalStateException("MaxMind marker not found");
        pointerBase = at + MARKER.length;
        Object meta = decode(new long[]{pointerBase});
        if (!(meta instanceof Map<?, ?> m)) throw new IllegalStateException("metadata is not a map");
        nodeCount = intField(m, "node_count");
        recordSize = intField(m, "record_size");
        ipVersion = intField(m, "ip_version");
        if (nodeCount <= 0 || (recordSize != 24 && recordSize != 28 && recordSize != 32)
                || (ipVersion != 4 && ipVersion != 6)) {
            throw new IllegalStateException("invalid metadata: nodes=" + nodeCount + " recordSize="
                    + recordSize + " ipVersion=" + ipVersion);
        }
        nodeBytes = recordSize / 4;
        searchTreeSize = (long) nodeCount * nodeBytes;
        pointerBase = searchTreeSize + SEPARATOR;
    }

    private boolean match(int at) {
        for (int k = 0; k < MARKER.length; k++) if (data[at + k] != MARKER[k]) return false;
        return true;
    }

    private static int intField(Map<?, ?> m, String key) {
        Object v = m.get(key);
        if (v instanceof Long l) return l.intValue();
        throw new IllegalStateException("missing metadata field " + key);
    }

    // ===================== ARBOL DE BUSQUEDA =====================

    // VALOR DE UN REGISTRO (IZQUIERDO bit=0, DERECHO bit=1) DEL NODO, SEGUN EL EMPAQUETADO DE recordSize BITS
    private long readRecord(int node, int bit) {
        int base = node * nodeBytes;
        if (recordSize == 24) {
            int o = base + bit * 3;
            return ((long) (data[o] & 0xFF) << 16) | ((data[o + 1] & 0xFF) << 8) | (data[o + 2] & 0xFF);
        }
        if (recordSize == 28) {
            // EL BYTE CENTRAL COMPARTE UN NIBBLE ALTO (IZQUIERDO) Y UNO BAJO (DERECHO)
            if (bit == 0) {
                return ((long) (data[base + 3] & 0xF0) << 20) | ((data[base] & 0xFF) << 16)
                        | ((data[base + 1] & 0xFF) << 8) | (data[base + 2] & 0xFF);
            }
            return ((long) (data[base + 3] & 0x0F) << 24) | ((data[base + 4] & 0xFF) << 16)
                    | ((data[base + 5] & 0xFF) << 8) | (data[base + 6] & 0xFF);
        }
        int o = base + bit * 4;
        return ((long) (data[o] & 0xFF) << 24) | ((data[o + 1] & 0xFF) << 16)
                | ((data[o + 2] & 0xFF) << 8) | (data[o + 3] & 0xFF);
    }

    // ===================== DECODIFICADOR DE LA SECCION DE DATOS =====================

    // DECODIFICA EL VALOR EN p[0] Y AVANZA p[0]; LOS PUNTEROS SALTAN SIN MOVER EL CURSOR EXTERIOR
    private Object decode(long[] p) {
        int ctrl = b(p);
        int type = ctrl >>> 5;
        if (type == 0) type = 7 + b(p);           // TIPO EXTENDIDO
        if (type == 1) return decode(new long[]{pointerTarget(ctrl, p)});

        int size = size(ctrl, p);
        return switch (type) {
            case 2 -> new String(data, (int) advance(p, size), size, StandardCharsets.UTF_8);   // UTF8
            case 5, 6, 9, 10 -> uint(p, size);                                                   // UINT16/32/64/128
            case 7 -> map(p, size);                                                              // MAPA
            case 11 -> array(p, size);                                                           // ARREGLO
            case 14 -> size != 0;                                                                // BOOLEANO
            case 4 -> { advance(p, size); yield null; }                                          // BYTES (SE SALTA)
            case 3 -> { advance(p, 8); yield null; }                                             // DOUBLE (SE SALTA)
            case 15 -> { advance(p, 4); yield null; }                                            // FLOAT (SE SALTA)
            default -> { advance(p, size); yield null; }                                         // OTROS: SE SALTAN
        };
    }

    // OFFSET ABSOLUTO DE UN PUNTERO: LOS 2 BITS DE TAMAÑO ELIGEN CUANTOS BYTES Y EL SESGO DEL VALOR
    private long pointerTarget(int ctrl, long[] p) {
        int ps = (ctrl >>> 3) & 0x3;
        long value;
        if (ps == 0) {
            value = ((long) (ctrl & 0x7) << 8) | b(p);
        } else if (ps == 1) {
            value = ((long) (ctrl & 0x7) << 16) | (b(p) << 8) | b(p);
            value += 2048;
        } else if (ps == 2) {
            value = ((long) (ctrl & 0x7) << 24) | (b(p) << 16) | (b(p) << 8) | b(p);
            value += 526336;
        } else {
            value = ((long) b(p) << 24) | (b(p) << 16) | (b(p) << 8) | b(p);
        }
        return pointerBase + value;
    }

    private Map<String, Object> map(long[] p, int size) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < size; i++) {
            Object key = decode(p);
            Object val = decode(p);
            if (key instanceof String s) out.put(s, val);
        }
        return out;
    }

    private List<Object> array(long[] p, int size) {
        List<Object> out = new ArrayList<>(size);
        for (int i = 0; i < size; i++) out.add(decode(p));
        return out;
    }

    private long uint(long[] p, int size) {
        long v = 0;
        for (int i = 0; i < size; i++) v = (v << 8) | b(p);
        return v;
    }

    // LEE EL TAMAÑO DEL BYTE DE CONTROL, CON HASTA 3 BYTES EXTRA PARA LOS VALORES GRANDES
    private int size(int ctrl, long[] p) {
        int size = ctrl & 0x1F;
        if (size < 29) return size;
        if (size == 29) return 29 + b(p);
        if (size == 30) return 285 + (b(p) << 8) + b(p);
        return 65821 + (b(p) << 16) + (b(p) << 8) + b(p);
    }

    private int b(long[] p) {
        return data[(int) p[0]++] & 0xFF;
    }

    // DEVUELVE EL OFFSET ACTUAL Y AVANZA n BYTES (PARA LEER BLOQUES DE LONGITUD FIJA)
    private long advance(long[] p, int n) {
        long at = p[0];
        p[0] += n;
        return at;
    }

    private static String strip(String ip) {
        String s = ip.trim();
        if (s.startsWith("[") && s.endsWith("]")) s = s.substring(1, s.length() - 1);
        int pct = s.indexOf('%');
        return pct >= 0 ? s.substring(0, pct) : s;
    }
}
