package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

// MAPEO IP→ASN POR DNS DE TEAM CYMRU: OBTIENE AS, PREFIJO Y PAIS CON ORIGIN/ORIGIN6.
// CONSULTA AS<N>.ASN.CYMRU.COM PARA EL OPERADOR Y USA SIEMPRE EL RESOLVER PUBLICO DE CLOUDFLARE.
public final class Cymru {
    private static final Marker IT = MarkerManager.getMarker(Cymru.class.getSimpleName());

    private Cymru() {}

    // BUSCA EL ASN DE UNA IP PUBLICA (V4 O V6); NULL SI NO ES PUBLICA O CYMRU NO RESPONDE.
    public static Asn lookup(Ip ip) {
        int timeout = TIMEOUTS.identityDnsMs;
        if (ip == null || !ip.global()) return null;
        List<String> txt = txt(originName(ip), timeout);
        if (txt.isEmpty()) return null;
        // "13335 | 104.16.0.0/12 | US | arin | 2010-07-14"  (EL PRIMER CAMPO PUEDE LISTAR VARIOS ASN)
        String[] f = txt.get(0).split("\\|");
        if (f.length < 3) return null;
        int number = firstInt(f[0]);
        Prefix prefix = Prefix.parse(f[1].trim());
        String country = f[2].trim();
        return new Asn(number, asName(number, timeout), prefix,
                country.isEmpty() ? null : country);
    }

    // NOMBRE DE CONSULTA DE LA ZONA ORIGIN PARA UNA IP: V4 CON OCTETOS INVERTIDOS, V6 CON NIBBLES INVERTIDOS.
    // UNA IPV6 MAPEADA SE CONSULTA COMO SU IPV4: LA ZONA IPV6 NO CONOCE ::ffff:0:0/96
    public static String originName(Ip ip) {
        ip = ip.identity();
        byte[] b = ip.bytes();
        if (!ip.v6()) return (b[3] & 255) + "." + (b[2] & 255) + "." + (b[1] & 255) + "." + (b[0] & 255) + "." + Endpoint.CYMRU_V4.host();
        // NIBBLE MENOS SIGNIFICATIVO PRIMERO: POR CADA BYTE, EL NIBBLE BAJO Y LUEGO EL ALTO, DE ATRAS HACIA ADELANTE
        StringBuilder sb = new StringBuilder(80);
        for (int i = b.length - 1; i >= 0; i--) {
            sb.append(Integer.toHexString(b[i] & 0x0F)).append('.');
            sb.append(Integer.toHexString((b[i] >> 4) & 0x0F)).append('.');
        }
        return sb.append(Endpoint.CYMRU_V6.host()).toString();
    }

    // NOMBRE DEL OPERADOR: "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US" -> EL ULTIMO CAMPO
    private static String asName(int asn, int timeoutMs) {
        if (asn <= 0) return null;
        List<String> txt = txt("AS" + asn + "." + Endpoint.CYMRU_AS.host(), timeoutMs);
        if (txt.isEmpty()) return null;
        String[] f = txt.get(0).split("\\|");
        if (f.length < 5) return null;
        String nm = f[4].trim();
        return nm.isEmpty() ? null : nm;
    }

    // CONSULTA TXT (CLASE IN) CONTRA EL RESOLVER PUBLICO EXPLICITO; LISTA VACIA SI NO HAY RESPUESTA
    private static List<String> txt(String name, int timeoutMs) {
        try {
            SimpleResolver res = DnsCheck.resolver(Dns.CLOUDFLARE.primary(false), timeoutMs);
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
}
