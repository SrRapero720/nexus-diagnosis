package com.nexus.diagnosis.net;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Comprobacion de resolver por UDP/53: arma una consulta DNS minima con el tipo parametrizado,
 * mide el RTT y confirma que responde. Soporta A, AAAA, MX, TXT y NS.
 * Cubre la latencia y disponibilidad reales; DoH/DoT/DNSSEC/fugas quedan para los modulos dedicados.
 */
public final class DnsCheck {
    private DnsCheck() {}

    public record Result(boolean ok, double ms) {}

    public record Aggregate(int ok, int total, double sumMs) {}

    /**
     * Consulta un tipo de registro DNS contra un resolver y mide el RTT en milisegundos.
     * @param type uno de "A", "AAAA", "MX", "TXT", "NS"; tipo desconocido se trata como A.
     */
    public static Result query(String resolver, String name, String type, int timeoutMs) {
        byte[] q = buildQuery(name, qtype(type));
        try (DatagramSocket sock = new DatagramSocket()) {
            sock.setSoTimeout(timeoutMs);
            InetAddress addr = InetAddress.getByName(resolver);
            // CONECTAR FILTRA POR ORIGEN: SOLO CUENTA LA RESPUESTA DEL PROPIO RESOLVER, NO UN DATAGRAMA AJENO
            sock.connect(addr, 53);
            long t0 = System.nanoTime();
            sock.send(new DatagramPacket(q, q.length, addr, 53));
            sock.receive(new DatagramPacket(new byte[512], 512));
            return new Result(true, (System.nanoTime() - t0) / 1_000_000.0);
        } catch (IOException e) {
            return new Result(false, -1);
        }
    }

    /**
     * Consulta varios tipos de registro contra un hostname por el resolver dado.
     * Suma los ms de los que responden; cuenta ok/total para cada tipo.
     */
    public static Aggregate check(String resolver, String name, List<String> types, int timeoutMs) {
        int ok = 0, total = 0;
        double sumMs = 0;
        for (String type: types) {
            total++;
            Result r = query(resolver, name, type, timeoutMs);
            if (r.ok()) {
                ok++;
                sumMs += r.ms();
            }
        }
        return new Aggregate(ok, total, sumMs);
    }

    // MAPEO DE TIPO DE REGISTRO A SU QTYPE DNS (RFC 1035 / RFC 3596)
    private static int qtype(String type) {
        return switch (type) {
            case "NS" -> 2;
            case "MX" -> 15;
            case "TXT" -> 16;
            case "AAAA" -> 28;
            default -> 1;
        };
    }

    // CABECERA DNS (RD=1) + QNAME + QTYPE PARAMETRIZADO + QCLASS IN
    private static byte[] buildQuery(String name, int qtype) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        int id = (int) (System.nanoTime() & 0xffff);
        o.write(id >> 8); o.write(id & 0xff);
        o.write(0x01); o.write(0x00);
        o.write(0x00); o.write(0x01);
        for (int i = 0; i < 6; i++) o.write(0x00);
        for (String label: name.split("\\.")) {
            byte[] b = label.getBytes(StandardCharsets.US_ASCII);
            o.write(b.length);
            o.write(b, 0, b.length);
        }
        o.write(0x00);
        o.write(qtype >> 8); o.write(qtype & 0xff);
        o.write(0x00); o.write(0x01);
        return o.toByteArray();
    }
}
