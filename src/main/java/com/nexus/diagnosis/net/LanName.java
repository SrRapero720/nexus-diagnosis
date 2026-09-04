package com.nexus.diagnosis.net;

import static com.nexus.diagnosis.config.Timing.*;

import com.nexus.diagnosis.config.Settings;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.PTRRecord;
import org.xbill.DNS.Record;
import org.xbill.DNS.ReverseMap;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Nombre local anunciado por un dispositivo de la LAN, cuando el DNS inverso (PTR) no lo conoce. Prueba primero
 * NetBIOS Node Status (NBSTAT), la via habitual en Windows, y si calla cae a mDNS inverso (PTR sobre 224.0.0.251
 * / ff02::fb), la via de los equipos .local. Devuelve "" si nadie anuncia: nunca inventa un nombre. Cacheado con
 * TTL como {@link SystemInfo#reverseName} porque el barrido reconsulta las mismas IP. Bloquea: fuera del hilo FX.
 */
public final class LanName {
    private static final Marker IT = MarkerManager.getMarker(LanName.class.getSimpleName());

    private static final int NBNS_PORT = 137, MDNS_PORT = 5353;
    // QU BIT (RESPUESTA UNICAST): BIT ALTO DE LA CLASE EN LA PREGUNTA mDNS, PARA QUE LA RESPUESTA LLEGUE A NUESTRO PUERTO
    private static final int MDNS_UNICAST = 0x8000;
    // SUFIJO 0x00 = SERVICIO WORKSTATION; EL NOMBRE UNICO CON ESE SUFIJO ES EL DEL EQUIPO (LOS DE GRUPO LLEVAN EL BIT G)
    private static final int NB_SUFFIX_WORKSTATION = 0x00, NB_GROUP_FLAG = 0x8000;

    private static final long HIT_TTL_MS = 30 * 60_000L, MISS_TTL_MS = 10 * 60_000L;
    private static final int CACHE_MAX = 1024;
    private static final Map<String, String[]> CACHE = new ConcurrentHashMap<>();

    // PETICION NBSTAT FIJA (50 BYTES): NOMBRE "*" RELLENO A 16 BYTES Y CODIFICADO EN PRIMER NIVEL, TIPO 0x0021, CLASE IN
    private static final byte[] NBSTAT_REQUEST = buildNbstatRequest();

    private LanName() {}

    public static void invalidate() { CACHE.clear(); }

    /** Mejor nombre local anunciado para la IP (NBNS y si no mDNS), o "" si nadie responde. Puede bloquear. */
    public static String of(String ip, Settings config) {
        if (Thread.currentThread().isInterrupted()) return "";
        if (ip == null || ip.isBlank()) return "";
        String[] hit = CACHE.get(ip);
        long now = System.currentTimeMillis();
        if (hit != null && now < Long.parseLong(hit[1])) return hit[0];

        // NBNS ES UNICAST: SOLO A IPv4 PRIVADA (NUNCA A UNA WAN). mDNS ES MULTICAST LINK-LOCAL, SEGURO EN CUALQUIER IP
        String name = "";
        int timeout = config.timing(NAME_TIMEOUT);
        if (ip.indexOf(':') < 0 && IpTools.isPrivate(ip)) name = nbns(ip, timeout);
        if (name.isEmpty() && !Thread.currentThread().isInterrupted()) name = mdns(ip, timeout);

        if (CACHE.size() >= CACHE_MAX) CACHE.clear();
        CACHE.put(ip, new String[]{name, Long.toString(now + (name.isEmpty() ? MISS_TTL_MS : HIT_TTL_MS))});
        return name;
    }

    // NODE STATUS REQUEST A <ip>:137 Y LECTURA DE LA LISTA DE NOMBRES: EL UNICO CON SUFIJO 0x00 ES EL NOMBRE DEL EQUIPO
    private static String nbns(String ip, int timeout) {
        try (DatagramSocket sock = new DatagramSocket()) {
            sock.setSoTimeout(timeout);
            InetAddress addr = InetAddress.getByName(ip);
            sock.send(new DatagramPacket(NBSTAT_REQUEST, NBSTAT_REQUEST.length, new InetSocketAddress(addr, NBNS_PORT)));
            byte[] buf = new byte[576];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            sock.receive(resp);
            byte[] r = resp.getData();
            int len = resp.getLength();
            // CABECERA(12) + ANCOUNT; SIN RESPUESTA NO HAY LISTA DE NOMBRES
            if (len < 57 || (((r[6] & 0xFF) << 8) | (r[7] & 0xFF)) < 1) return "";
            int p = 12;
            // SALTA EL RR_NAME: PUNTERO DE COMPRESION (0xC0..) O ETIQUETA CON LONGITUD Y TERMINADOR 0x00
            if ((r[p] & 0xC0) == 0xC0) p += 2;
            else { p += 1 + (r[p] & 0xFF); if (p < len && r[p] == 0) p++; }
            p += 2 + 2 + 4 + 2;             // TYPE + CLASS + TTL + RDLENGTH
            if (p >= len) return "";
            int num = r[p++] & 0xFF;
            // CADA ENTRADA: 15 BYTES DE NOMBRE + 1 DE SUFIJO + 2 DE FLAGS = 18; EL BIT G (0x8000) MARCA NOMBRE DE GRUPO
            for (int i = 0; i < num && p + 18 <= len; i++, p += 18) {
                int suffix = r[p + 15] & 0xFF;
                int flags = ((r[p + 16] & 0xFF) << 8) | (r[p + 17] & 0xFF);
                if (suffix == NB_SUFFIX_WORKSTATION && (flags & NB_GROUP_FLAG) == 0) {
                    String name = new String(r, p, 15, StandardCharsets.US_ASCII).trim();
                    if (!name.isEmpty() && !name.equals("*")) return name;
                }
            }
        } catch (SocketTimeoutException e) {
            // HOST SIN NETBIOS / NO WINDOWS / FILTRADO: SILENCIO, SIN NOMBRE
        } catch (Exception e) {
            LOGGER.debug(IT, "NBNS node status failed for {}", ip, e);
        }
        return "";
    }

    // PTR INVERSO POR mDNS CON EL BIT QU: LA RESPUESTA LLEGA UNICAST A NUESTRO PUERTO EFIMERO SIN UNIRNOS AL GRUPO
    private static String mdns(String ip, int timeout) {
        boolean v6 = ip.indexOf(':') >= 0;
        try (DatagramSocket sock = new DatagramSocket()) {
            sock.setSoTimeout(timeout);
            InetAddress addr = InetAddress.getByName(IpTools.stripZone(ip));
            Name rev = ReverseMap.fromAddress(addr);
            Message query = Message.newQuery(Record.newRecord(rev, Type.PTR, DClass.IN | MDNS_UNICAST));
            byte[] wire = query.toWire();
            InetAddress group = InetAddress.getByName(v6 ? "ff02::fb" : "224.0.0.251");
            sock.send(new DatagramPacket(wire, wire.length, new InetSocketAddress(group, MDNS_PORT)));
            byte[] buf = new byte[1500];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            sock.receive(resp);
            Message answer = new Message(Arrays.copyOf(resp.getData(), resp.getLength()));
            for (Record rec: answer.getSection(Section.ANSWER)) {
                if (rec.getType() == Type.PTR) {
                    String target = ((PTRRecord) rec).getTarget().toString();
                    if (target.endsWith(".")) target = target.substring(0, target.length() - 1);
                    if (!target.isEmpty()) return target;
                }
            }
        } catch (SocketTimeoutException e) {
            // NADIE ANUNCIA ESA IP POR mDNS: SILENCIO, SIN NOMBRE
        } catch (Exception e) {
            LOGGER.debug(IT, "mDNS reverse failed for {}", ip, e);
        }
        return "";
    }

    // ARMA LA PETICION NBSTAT: HEADER + NOMBRE "*" (16 BYTES) CODIFICADO EN PRIMER NIVEL (CADA BYTE -> DOS NIBBLES+'A')
    private static byte[] buildNbstatRequest() {
        byte[] req = new byte[50];
        req[0] = 0x4E; req[1] = 0x42;   // TRANSACTION ID ("NB")
        req[5] = 0x01;                  // QDCOUNT = 1
        req[12] = 0x20;                 // LONGITUD DEL NOMBRE CODIFICADO = 32
        byte[] nb = new byte[16];
        nb[0] = '*';                    // RESTO A 0x00
        for (int i = 0; i < 16; i++) {
            int b = nb[i] & 0xFF;
            req[13 + i * 2] = (byte) ('A' + ((b >> 4) & 0xF));
            req[14 + i * 2] = (byte) ('A' + (b & 0xF));
        }
        req[45] = 0x00;                 // TERMINADOR DEL NOMBRE
        req[47] = 0x21;                 // QTYPE = NBSTAT (0x0021)
        req[49] = 0x01;                 // QCLASS = IN (0x0001)
        return req;
    }
}
