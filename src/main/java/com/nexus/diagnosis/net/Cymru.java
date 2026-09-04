package com.nexus.diagnosis.net;

import static com.nexus.diagnosis.config.Timing.*;

import com.nexus.diagnosis.config.Settings;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

import com.nexus.diagnosis.data.Asn;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Mapeo IP→ASN por las zonas DNS de Team Cymru: {@code origin.asn.cymru.com} (v4, octetos invertidos) y
 * {@code origin6.asn.cymru.com} (v6, nibbles invertidos) dan el numero de AS, el prefijo y el pais; una
 * segunda consulta a {@code AS<n>.asn.cymru.com} da el nombre del operador. Consulta siempre a un resolver
 * publico explicito (1.1.1.1), porque la ruta :53 del ISP de esta maquina esta intervenida.
 */
public final class Cymru {
    private static final Marker IT = MarkerManager.getMarker(Cymru.class.getSimpleName());
    private static final String RESOLVER = "1.1.1.1";

    private Cymru() {}

    /** Busca el ASN de una IP publica (v4 o v6); null si es privada, invalida o Cymru no responde. */
    /** Busca el ASN conservando el timeout de DNS de la ronda que la inicio. */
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

    /**
     * Nombre de consulta de la zona origin para una IP: v4 con octetos invertidos, v6 con nibbles invertidos.
     * Puro y sin DNS (el literal v6 se expande a 16 bytes localmente); devuelve null si no es un literal IP.
     */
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
