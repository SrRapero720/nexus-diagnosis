package com.nexus.diagnosis.net;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Verifica el lector MaxMind DB contra un fichero fabricado a mano (record_size=32, IPv6, tres redes): decodifica
 * numero y organizacion, resuelve un v4 bajo ::/96, sigue un puntero de registro compartido, devuelve null para
 * una red ausente y rechaza sin romper un fichero corrupto. Sin datos de MaxMind: el arbol se genera en la prueba.
 */
class MmdbTest {

    @Test
    void decodesBothFieldsForV6AndV4() throws Exception {
        Mmdb db = load(fixture());
        assertNotNull(db, "fixture must open");

        Asn v6 = db.lookup("2001:db8::1");
        assertNotNull(v6, "2001:db8::/32 must resolve");
        assertEquals(64500, v6.number());
        assertEquals("Fixture Net One", v6.name());

        // v4 BAJO ::/96 (LA CONVERSION v4->v6 DEL LECTOR)
        Asn v4 = db.lookup("1.2.3.4");
        assertNotNull(v4, "1.2.3.0/24 must resolve via ::/96");
        assertEquals(64501, v4.number());
        assertEquals("Fixture Net Two", v4.name());
    }

    @Test
    void followsSharedRecordPointer() throws Exception {
        Mmdb db = load(fixture());
        // 2400::/8 APUNTA (PUNTERO DE DATOS) AL MISMO REGISTRO QUE 2001:db8::/32
        Asn a = db.lookup("2400::1");
        assertNotNull(a, "2400::/8 must resolve through the data pointer");
        assertEquals(64500, a.number());
        assertEquals("Fixture Net One", a.name());
    }

    @Test
    void absentNetworksReturnNull() throws Exception {
        Mmdb db = load(fixture());
        assertNull(db.lookup("9.9.9.9"), "uncovered v4 must be null");
        assertNull(db.lookup("2001:dead::1"), "uncovered v6 must be null");
    }

    @Test
    void malformedFileIsRejectedGracefully() throws Exception {
        Path bad = Files.createTempFile("nexus-bad", ".mmdb");
        try {
            Files.write(bad, "this is not a MaxMind database".getBytes(StandardCharsets.UTF_8));
            assertNull(Mmdb.open(bad), "a file without the marker must return null, not throw");
            Files.write(bad, new byte[0]);
            assertNull(Mmdb.open(bad), "an empty file must return null");
            assertNull(Mmdb.open(Path.of("does-not-exist-" + System.nanoTime() + ".mmdb")), "absent file must be null");
        } finally {
            Files.deleteIfExists(bad);
        }
    }

    // ===================== CARGA =====================

    private static Mmdb load(byte[] bytes) throws Exception {
        Path f = Files.createTempFile("nexus-fixture", ".mmdb");
        f.toFile().deleteOnExit();
        Files.write(f, bytes);
        return Mmdb.open(f);
    }

    // ===================== FABRICA DEL FICHERO =====================

    // ARMA UNA BASE VALIDA: SECCION DE DATOS, ARBOL, SEPARADOR DE 16 BYTES, MARCADOR Y METADATOS
    private static byte[] fixture() throws Exception {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        int dA = data.size();
        mapHeader(data, 2);
        str(data, "autonomous_system_number");
        uint(data, 64500);
        str(data, "autonomous_system_organization");
        str(data, "Fixture Net One");
        int dB = data.size();
        mapHeader(data, 2);
        str(data, "autonomous_system_number");
        uint(data, 64501);
        str(data, "autonomous_system_organization");
        str(data, "Fixture Net Two");
        int dPtr = data.size();
        pointer(data, dA);   // REGISTRO COMPARTIDO: PUNTERO AL MAPA DE dataA

        List<int[]> nodes = new ArrayList<>();
        nodes.add(new int[]{-1, -1, -1, -1});   // RAIZ
        insert(nodes, InetAddress.getByName("2001:db8::").getAddress(), 32, dA);
        byte[] v4 = new byte[16];
        v4[12] = 1;
        v4[13] = 2;
        v4[14] = 3;   // 1.2.3.0/24 BAJO ::/96 -> PREFIJO 120
        insert(nodes, v4, 120, dB);
        insert(nodes, InetAddress.getByName("2400::").getAddress(), 8, dPtr);

        int nodeCount = nodes.size();
        ByteArrayOutputStream tree = new ByteArrayOutputStream();
        for (int[] n: nodes) {
            record32(tree, recordValue(n, 0, nodeCount));
            record32(tree, recordValue(n, 1, nodeCount));
        }

        ByteArrayOutputStream meta = new ByteArrayOutputStream();
        mapHeader(meta, 5);
        str(meta, "node_count");
        uint(meta, nodeCount);
        str(meta, "record_size");
        uint(meta, 32);
        str(meta, "ip_version");
        uint(meta, 6);
        str(meta, "binary_format_major_version");
        uint(meta, 2);
        str(meta, "database_type");
        str(meta, "GeoLite2-ASN");

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(tree.toByteArray());
        out.writeBytes(new byte[16]);                 // SEPARADOR
        out.writeBytes(data.toByteArray());
        out.write(0xAB);
        out.write(0xCD);
        out.write(0xEF);
        out.writeBytes("MaxMind.com".getBytes(StandardCharsets.US_ASCII));
        out.writeBytes(meta.toByteArray());
        return out.toByteArray();
    }

    private static long recordValue(int[] node, int bit, int nodeCount) {
        int child = node[bit];
        int data = node[2 + bit];
        if (child >= 0) return child;                 // PUNTERO A NODO
        if (data >= 0) return nodeCount + 16L + data; // PUNTERO A DATOS
        return nodeCount;                             // SIN DATOS
    }

    private static void insert(List<int[]> nodes, byte[] key, int prefixLen, int dataOff) {
        int cur = 0;
        for (int i = 0; i < prefixLen; i++) {
            int bit = (key[i >> 3] >> (7 - (i & 7))) & 1;
            if (i == prefixLen - 1) {
                nodes.get(cur)[2 + bit] = dataOff;
                return;
            }
            int child = nodes.get(cur)[bit];
            if (child < 0) {
                child = nodes.size();
                nodes.add(new int[]{-1, -1, -1, -1});
                nodes.get(cur)[bit] = child;
            }
            cur = child;
        }
    }

    // ===================== CODIFICACION =====================

    private static void record32(ByteArrayOutputStream b, long v) {
        b.write((int) ((v >> 24) & 0xFF));
        b.write((int) ((v >> 16) & 0xFF));
        b.write((int) ((v >> 8) & 0xFF));
        b.write((int) (v & 0xFF));
    }

    private static void mapHeader(ByteArrayOutputStream b, int size) {
        control(b, 7, size);
    }

    private static void str(ByteArrayOutputStream b, String s) {
        byte[] u = s.getBytes(StandardCharsets.UTF_8);
        control(b, 2, u.length);
        b.writeBytes(u);
    }

    private static void uint(ByteArrayOutputStream b, long v) {
        // BYTES SIGNIFICATIVOS EN BIG-ENDIAN (0 BYTES SI v==0)
        int n = 0;
        long t = v;
        while (t != 0) {
            n++;
            t >>>= 8;
        }
        control(b, 6, n);
        for (int i = n - 1; i >= 0; i--) b.write((int) ((v >> (i * 8)) & 0xFF));
    }

    private static void pointer(ByteArrayOutputStream b, int value) {
        // PUNTERO ps=0 (11 BITS, OFFSET < 2048): SUFICIENTE PARA EL FICHERO DE PRUEBA
        b.write(0x20 | ((value >> 8) & 0x7));
        b.write(value & 0xFF);
    }

    private static void control(ByteArrayOutputStream b, int type, int size) {
        int ctrl = type << 5;
        if (size < 29) {
            b.write(ctrl | size);
        } else if (size < 29 + 256) {
            b.write(ctrl | 29);
            b.write(size - 29);
        } else {
            b.write(ctrl | 30);
            int s = size - 285;
            b.write((s >> 8) & 0xFF);
            b.write(s & 0xFF);
        }
    }
}
