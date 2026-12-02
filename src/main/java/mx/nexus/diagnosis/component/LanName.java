package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.time.Duration;
import java.io.IOException;

import mx.nexus.diagnosis.nativebridge.InterfaceDatagram;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;

/**
 * Nombre local anunciado por un dispositivo de la LAN cuando el DNS inverso (PTR) no lo conoce.
 * Bloquea, por lo que debe llamarse fuera del hilo FX.
 */
public final class LanName {
    private static final Marker IT = MarkerManager.getMarker(LanName.class.getSimpleName());

    private static final int NBNS_PORT = 137;
    // QU BIT (RESPUESTA UNICAST): BIT ALTO DE LA CLASE EN LA PREGUNTA mDNS, PARA QUE LA RESPUESTA LLEGUE A NUESTRO PUERTO
    private static final int MDNS_UNICAST = 0x8000;
    // SUFIJO 0x00 = SERVICIO WORKSTATION. EL NOMBRE UNICO CON ESE SUFIJO ES EL DEL EQUIPO (LOS DE GRUPO LLEVAN EL BIT G).
    // 0x20 = SERVICIO SERVER: EL EQUIPO COMPARTE ARCHIVOS O IMPRESORAS POR SMB
    private static final int NB_SUFFIX_WORKSTATION = 0x00, NB_SUFFIX_SERVER = 0x20, NB_GROUP_FLAG = 0x8000;

    // PETICION NBSTAT FIJA (50 BYTES): NOMBRE "*" RELLENO A 16 BYTES Y CODIFICADO EN PRIMER NIVEL, TIPO 0x0021, CLASE IN
    private static final byte[] NBSTAT_REQUEST = buildNbstatRequest();

    private LanName() {}

    /**
     * Respuesta NBSTAT de un equipo: su nombre único de estación, el UNIT_ID que anuncia y si registra el servicio
     * Server (sufijo 0x20) de compartición de archivos o impresoras.
     */
    public record Identity(String name, Mac mac, boolean server) {
        public static final Identity NONE = new Identity("", null, false);
    }
    private record Query(Ip ip, Ip source, int interfaceIndex, int timeout) {}

    /** Devuelve el nombre del equipo por NetBIOS y luego por mDNS, vacío si ninguno responde. */
    public static String query(Ip ip, Ip source, int ifIndex) {
        if (Thread.currentThread().isInterrupted() || ip == null || source == null || ifIndex <= 0) return "";
        int timeout = LAN.nameMs;
        String name = nodeStatus(ip, source, ifIndex, timeout).name();
        if (name.isEmpty() && !Thread.currentThread().isInterrupted()) name = mdns(ip, source, ifIndex, timeout);
        return name;
    }

    /** Consulta el estado de nodo NetBIOS de la IP, solo en IPv4 y dentro de redes internas, y devuelve la identidad anunciada. */
    public static Identity nodeStatus(Ip ip, Ip source, int ifIndex, int timeout) {
        // NETBIOS SOLO EXISTE EN IPV4 Y SOLO SE PREGUNTA DENTRO DE REDES INTERNAS (RFC 1918 O EL ESPACIO CGNAT)
        if (ip == null || source == null || ip.v6() || ip.scope() != Ip.Scope.PRIVATE && ip.scope() != Ip.Scope.SHARED
                || ifIndex <= 0 || Thread.currentThread().isInterrupted())
            return Identity.NONE;
        return Diagnostics.measure(new Query(ip, source, ifIndex, timeout), Duration.ofSeconds(30),
                () -> nbns(ip, source, ifIndex, timeout));
    }

    private static Identity nbns(Ip ip, Ip source, int ifIndex, int timeout) {
        try (InterfaceDatagram socket = new InterfaceDatagram(ifIndex, source.inet(),
                new InetSocketAddress(ip.inet(), NBNS_PORT))) {
            socket.send(NBSTAT_REQUEST);
            byte[] response = receive(socket, timeout);
            return response == null ? Identity.NONE : parseNbns(response);
        } catch (Exception failure) {
            LOGGER.debug(IT, "Scoped NBNS failed for {} via {}", ip, scope(source, ifIndex), failure);
            return Identity.NONE;
        }
    }

    private static String mdns(Ip ip, Ip source, int ifIndex, int timeout) {
        Endpoint mdns = ip.v6() ? Endpoint.MDNS_V6 : Endpoint.MDNS_V4;
        try (MulticastSocket socket = new MulticastSocket(new InetSocketAddress(source.zoned(ifIndex).inet(), 0))) {
            // SE PREGUNTA EL PTR INVERSO DE LA IP AL GRUPO mDNS: EL DUENO RESPONDE CON SU NOMBRE .local
            Name reverse = ReverseMap.fromAddress(ip.unzoned().inet());
            Message query = Message.newQuery(Record.newRecord(reverse, Type.PTR, DClass.IN | MDNS_UNICAST));
            // EL GRUPO IPV6 ff02::fb ES DE ALCANCE DE ENLACE: NECESITA LA ZONA DE LA INTERFAZ PARA SALIR POR ELLA
            InetAddress group = mdns.ip().zoned(ifIndex).inet();
            NetworkInterface network = NetworkInterface.getByIndex(ifIndex);
            if (network == null) return "";
            socket.setNetworkInterface(network);
            socket.setTimeToLive(255);
            byte[] wire = query.toWire();
            // QU RECIBE RESPUESTAS UNICAST DE CADA HOST; UN SOCKET CONNECTED AL GRUPO LAS DESCARTARÍA.
            socket.send(new DatagramPacket(wire, wire.length, new InetSocketAddress(group, mdns.port())));
            long deadline = System.nanoTime() + Math.max(1, timeout) * 1_000_000L;
            while (!Thread.currentThread().isInterrupted() && System.nanoTime() < deadline) {
                socket.setSoTimeout((int) Math.max(1, Math.min(100, (deadline - System.nanoTime()) / 1_000_000L)));
                DatagramPacket response = new DatagramPacket(new byte[1500], 1500);
                try { socket.receive(response); }
                catch (SocketTimeoutException pending) { continue; }
                String name = parseMdns(Arrays.copyOf(response.getData(), response.getLength()), reverse);
                if (!name.isBlank()) return name;
            }
        } catch (Exception failure) {
            LOGGER.debug(IT, "Scoped mDNS failed for {} via {}", ip, scope(source, ifIndex), failure);
        }
        return "";
    }

    static String parseMdns(byte[] packet, Name reverse) throws IOException {
        Message answer = new Message(packet);
        if (!answer.getHeader().getFlag(Flags.QR)) return "";
        for (Record record: answer.getSection(Section.ANSWER))
            if (record instanceof PTRRecord ptr && record.getName().equals(reverse)) {
                String target = ptr.getTarget().toString();
                return target.endsWith(".") ? target.substring(0, target.length() - 1) : target;
            }
        return "";
    }

    private static byte[] receive(InterfaceDatagram socket, int timeout) throws Exception {
        long deadline = System.nanoTime() + Math.max(1, timeout) * 1_000_000L;
        while (System.nanoTime() < deadline && !Thread.currentThread().isInterrupted()) {
            byte[] response = socket.receive();
            if (response != null) return response;
            Thread.sleep(5);
        }
        return null;
    }

    private static String scope(Ip source, int ifIndex) { return source + "#" + ifIndex; }

    static Identity parseNbns(byte[] r) {
        if (r == null || r.length < 12 || r[0] != 0x4E || r[1] != 0x42
                || (r[2] & 0xF8) != 0x80 || (r[3] & 0x0F) != 0) return Identity.NONE;
        int questions = ((r[4] & 255) << 8) | (r[5] & 255), answers = ((r[6] & 255) << 8) | (r[7] & 255);
        if (questions > 1 || answers != 1) return Identity.NONE;
        int p = 12;
        for (int record = 0; record <= questions; record++) {
            boolean end = false;
            while (p < r.length) {
                int length = r[p++] & 255;
                if (length == 0) { end = true; break; }
                if ((length & 0xC0) == 0xC0) { p++; end = p <= r.length; break; }
                if (length > 63 || p + length > r.length) return Identity.NONE;
                p += length;
            }
            if (!end) return Identity.NONE;
            if (record < questions) p += 4;
        }
        if (p + 10 > r.length || r[p] != 0 || r[p + 1] != 0x21 || r[p + 2] != 0 || r[p + 3] != 1) return Identity.NONE;
        int length = ((r[p + 8] & 255) << 8) | (r[p + 9] & 255);
        p += 10;
        if (length < 7 || p + length > r.length) return Identity.NONE;
        int count = r[p++] & 255;
        if (1 + count * 18 + 6 > length) return Identity.NONE;
        String name = "";
        boolean server = false;
        for (int i = 0; i < count; i++, p += 18) {
            int flags = ((r[p + 16] & 255) << 8) | (r[p + 17] & 255);
            if ((flags & NB_GROUP_FLAG) != 0) continue;
            if (r[p + 15] == NB_SUFFIX_SERVER) server = true;
            if (r[p + 15] == NB_SUFFIX_WORKSTATION) {
                String candidate = new String(r, p, 15, StandardCharsets.US_ASCII).trim();
                if (!candidate.equals("*") && candidate.chars().allMatch(c -> c >= 32 && c < 127)) name = candidate;
            }
        }
        // UNIT_ID ES ANUNCIADO POR EL HOST REMOTO; NO ES LA MAC DEL SIGUIENTE SALTO ARP.
        Mac mac = Mac.of(Arrays.copyOfRange(r, p, p + 6));
        return new Identity(name, mac != null && mac.unicast() ? mac : null, server);
    }

    // ARMA LA PETICION NBSTAT: HEADER + NOMBRE "*" (16 BYTES) CODIFICADO EN PRIMER NIVEL (CADA BYTE -> DOS NIBBLES+'A')
    private static byte[] buildNbstatRequest() {
        byte[] req = new byte[50];
        req[0] = 0x4E;
        req[1] = 0x42;   // TRANSACTION ID ("NB")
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
