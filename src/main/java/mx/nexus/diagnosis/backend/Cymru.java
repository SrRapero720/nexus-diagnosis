package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.Asn;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.Timing.IDENTITY_DNS_TIMEOUT;

// MAPEO IP→ASN POR DNS DE TEAM CYMRU: OBTIENE AS, PREFIJO Y PAIS CON ORIGIN/ORIGIN6.
// CONSULTA AS<N>.ASN.CYMRU.COM PARA EL OPERADOR Y USA SIEMPRE EL RESOLVER PUBLICO 1.1.1.1.
public final class Cymru {
    private static final Marker IT = MarkerManager.getMarker(Cymru.class.getSimpleName());
    private static final String RESOLVER = "1.1.1.1";

    private Cymru() {}

    // BUSCA EL ASN DE UNA IP PUBLICA (V4 O V6); NULL SI ES PRIVADA, INVALIDA O CYMRU NO RESPONDE.
    // BUSCA EL ASN CONSERVANDO EL TIMEOUT DE DNS DE LA RONDA QUE LA INICIO.
    public static Asn lookup(String ip, Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        if (ip == null || ip.isBlank() || IpTools.isPrivate(ip)) return null;
        String name = originName(ip);
        if (name == null) return null;
        List<String> txt = txt(name, settings.timing(IDENTITY_DNS_TIMEOUT));
        if (txt.isEmpty()) return null;
        // "13335 | 104.16.0.0/12 | US | arin | 2010-07-14"  (EL PRIMER CAMPO PUEDE LISTAR VARIOS ASN)
        String[] f = txt.get(0).split("\\|");
        if (f.length < 3) return null;
        int number = firstInt(f[0]);
        String prefix = f[1].trim();
        String country = f[2].trim();
        return new Asn(number, asName(number, settings.timing(IDENTITY_DNS_TIMEOUT)), prefix.isEmpty() ? null : prefix,
                country.isEmpty() ? null : country);
    }

    // NOMBRE DE CONSULTA DE LA ZONA ORIGIN PARA UNA IP: V4 CON OCTETOS INVERTIDOS, V6 CON NIBBLES INVERTIDOS.
    // PURO Y SIN DNS (EL LITERAL V6 SE EXPANDE A 16 BYTES LOCALMENTE); DEVUELVE NULL SI NO ES UN LITERAL IP.
    public static String originName(String ip) {
        String s = strip(ip);
        if (IpTools.isV4Literal(s)) {
            String[] o = s.split("\\.");
            return o[3] + "." + o[2] + "." + o[1] + "." + o[0] + ".origin.asn.cymru.com";
        }
        if (!IpTools.isV6Literal(s)) return null;
        byte[] b;
        try {
            b = InetAddress.getByName(s).getAddress();
        } catch (UnknownHostException e) {
            return null;
        }
        if (b.length != 16) return null;
        // NIBBLE MENOS SIGNIFICATIVO PRIMERO: POR CADA BYTE, EL NIBBLE BAJO Y LUEGO EL ALTO, DE ATRAS HACIA ADELANTE
        StringBuilder sb = new StringBuilder(80);
        for (int i = b.length - 1; i >= 0; i--) {
            sb.append(Integer.toHexString(b[i] & 0x0F)).append('.');
            sb.append(Integer.toHexString((b[i] >> 4) & 0x0F)).append('.');
        }
        return sb.append("origin6.asn.cymru.com").toString();
    }

    // NOMBRE DEL OPERADOR: "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US" -> EL ULTIMO CAMPO
    private static String asName(int asn, int timeoutMs) {
        if (asn <= 0) return null;
        List<String> txt = txt("AS" + asn + ".asn.cymru.com", timeoutMs);
        if (txt.isEmpty()) return null;
        String[] f = txt.get(0).split("\\|");
        if (f.length < 5) return null;
        String nm = f[4].trim();
        return nm.isEmpty() ? null : nm;
    }

    // CONSULTA TXT (CLASE IN) CONTRA EL RESOLVER PUBLICO EXPLICITO; LISTA VACIA SI NO HAY RESPUESTA
    private static List<String> txt(String name, int timeoutMs) {
        try {
            SimpleResolver res = DnsCheck.resolver(RESOLVER, timeoutMs);
            Message q = Message.newQuery(Record.newRecord(Name.fromString(name, Name.root), Type.TXT, DClass.IN));
            Message resp = res.send(q);
            if (resp.getRcode() != Rcode.NOERROR) return List.of();
            List<String> out = new ArrayList<>();
            for (Record r: resp.getSection(Section.ANSWER)) {
                if (r instanceof TXTRecord t) out.addAll(t.getStrings());
            }
            return out;
        } catch (IOException e) {
            LOGGER.debug(IT, "Cymru TXT {} failed", name, e);
            return List.of();
        }
    }

    // PRIMER ENTERO DE UN CAMPO QUE PUEDE LLEVAR VARIOS ASN SEPARADOS POR ESPACIOS; 0 SI NO HAY NINGUNO
    private static int firstInt(String field) {
        for (String tok: field.trim().split("\\s+")) {
            try {
                return Integer.parseInt(tok);
            } catch (NumberFormatException ignored) {
                // SIGUIENTE TOKEN
            }
        }
        return 0;
    }

    private static String strip(String ip) {
        String s = ip.trim();
        if (s.startsWith("[") && s.endsWith("]")) s = s.substring(1, s.length() - 1);
        int pct = s.indexOf('%');
        return pct >= 0 ? s.substring(0, pct) : s;
    }
}
