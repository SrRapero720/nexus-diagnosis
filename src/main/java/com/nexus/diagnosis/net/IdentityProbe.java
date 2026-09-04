package com.nexus.diagnosis.net;

import static com.nexus.diagnosis.config.Timing.*;

import com.nexus.diagnosis.config.Settings;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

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
 * Identidad externa real de esta maquina. La IP publica se descubre primero por DNS (OpenDNS
 * {@code myip.opendns.com} y el cross-check {@code whoami.cloudflare} CHAOS), con HTTP (ipify) solo como
 * respaldo; el ASN sale de Team Cymru, y el nombre humano del operador se enriquece con RDAP. La cache
 * {@code asnOf} tambien resuelve el ASN de los saltos de la topologia.
 */
public final class IdentityProbe {
    private static final Marker IT = MarkerManager.getMarker(IdentityProbe.class.getSimpleName());
    private static final String OPENDNS_V4 = "208.67.222.222";
    private static final String OPENDNS_V6 = "2620:119:35::35";
    private static final String CF_V4 = "1.1.1.1";
    private static final String CF_V6 = "2606:4700:4700::1111";

    // SOLO LOS DATOS COMPLETOS SE RETIENEN; UN FALLO TEMPORAL DE DNS DEBE PODER RECUPERARSE.
    private static final Map<String, Asn> ASN_CACHE = new ConcurrentHashMap<>();

    private IdentityProbe() {}

    /**
     * Identidad externa: IPs publicas v4/v6, sus ASN (nullable), el mejor rotulo de ISP y una nota de origen.
     * Los campos de texto nunca son null (cadena vacia si no hay dato) para no romper a los consumidores de UI.
     */
    public record Identity(String publicV4, String publicV6, Asn asnV4, Asn asnV6, String isp, String source) {
        public String asnLabel() {
            return asnV4 != null ? asnV4.label() : asnV6 != null ? asnV6.label() : "";
        }
    }

    // ARMA LA IDENTIDAD COMPLETA; BLOQUEANTE (DNS + HTTP), LLAMAR EN UN HILO DE FONDO
    /** Arma una identidad completa con una sola foto de timeouts. */
    public static Identity identity(Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        String v4 = publicV4(settings);
        String v6 = publicV6(settings);
        Asn asnV4 = asnOf(v4, settings);
        Asn asnV6 = asnOf(v6, settings);
        Rdap.Info rdap = v4 != null ? Rdap.of(v4, settings) : null;
        if (rdap == null && v6 != null) rdap = Rdap.of(v6, settings);
        String rdapOrg = rdap != null ? rdap.best() : null;
        // MEJOR ROTULO ISP: ORG DE RDAP POR ENCIMA DEL NOMBRE DE AS (CYMRU)
        String cymruName = asnV4 != null ? asnV4.name() : asnV6 != null ? asnV6.name() : null;
        String isp = rdapOrg != null && !rdapOrg.isBlank() ? rdapOrg : cymruName;
        String source = (asnV4 != null || asnV6 != null ? "cymru" : "dns")
                + (rdapOrg != null ? "+rdap" : "");
        Identity id = new Identity(nz(v4), nz(v6), asnV4, asnV6, nz(isp), source);
        LOGGER.info(IT, "Identity v4={} v6={} asn={} isp={} src={}", id.publicV4(), id.publicV6(),
                id.asnLabel(), id.isp(), id.source());
        return id;
    }

    /**
     * ASN de una IP publica, cacheado por la sesion, via Team Cymru. Devuelve null para IPs privadas/CGNAT o
     * cuando ninguna fuente resuelve.
     */
    /** Busca ASN con el timeout de la ronda, incluido cuando la topologia corre subtrabajos. */
    public static Asn asnOf(String ip, Settings settings) {
        if (settings == null) throw new IllegalArgumentException("settings is null");
        return asnOf(ip, candidate -> Cymru.lookup(candidate, settings));
    }

    static Asn asnOf(String ip, Function<String, Asn> lookup) {
        if (ip == null || ip.isBlank() || IpTools.isPrivate(ip)) return null;
        Asn cached = ASN_CACHE.get(ip);
        if (cached != null) return cached;
        Asn found = lookup.apply(ip);
        if (found != null && found.number() > 0 && found.name() != null && !found.name().isBlank()) ASN_CACHE.put(ip, found);
        return found;
    }

    // ===================== IP PUBLICA =====================

    // v4: OpenDNS myip PRIMERO, CROSS-CHECK CON whoami.cloudflare (CHAOS), HTTP (ipify) DE RESPALDO
    private static String publicV4(Settings settings) {
        String od = dnsAddr(OPENDNS_V4, "myip.opendns.com", "A", settings);
        String cf = chaosTxt(CF_V4, "whoami.cloudflare", settings);
        if (od != null && cf != null && !od.equals(cf)) {
            LOGGER.debug(IT, "public v4 mismatch OpenDNS={} Cloudflare={}", od, cf);
        }
        if (od != null && IpTools.isV4Literal(od)) return od;
        if (cf != null && IpTools.isV4Literal(cf)) return cf;
        return httpIp("https://api.ipify.org", false, settings);
    }

    // v6: whoami.cloudflare CHAOS SOBRE TRANSPORTE v6 (SOLO RESUELVE CON SALIDA v6), OpenDNS Y ipify DE RESPALDO
    private static String publicV6(Settings settings) {
        String cf = chaosTxt(CF_V6, "whoami.cloudflare", settings);
        if (cf != null && cf.contains(":")) return cf;
        String od = dnsAddr(OPENDNS_V6, "myip.opendns.com", "AAAA", settings);
        if (od != null && od.contains(":")) return od;
        return httpIp("https://api6.ipify.org", true, settings);
    }

    // RESUELVE A/AAAA CONTRA UN RESOLVER EXPLICITO Y DEVUELVE LA PRIMERA RESPUESTA QUE SEA UNA IP
    private static String dnsAddr(String resolverIp, String name, String type, Settings settings) {
        DnsCheck.Result r = DnsCheck.query(resolverIp, name, type, settings.timing(IDENTITY_DNS_TIMEOUT));
        if (r.status() == DnsCheck.Status.OK) {
            for (String a: r.answers()) if (IpTools.isIp(a)) return a;
        }
        return null;
    }

    // CONSULTA TXT CLASE CHAOS (whoami.cloudflare DEVUELVE LA IP DE ORIGEN COMO TEXTO); null SI NO RESPONDE
    private static String chaosTxt(String resolverIp, String name, Settings settings) {
        try {
            SimpleResolver res = DnsCheck.resolver(resolverIp, settings.timing(IDENTITY_DNS_TIMEOUT));
            Message q = Message.newQuery(Record.newRecord(Name.fromString(name, Name.root), Type.TXT, DClass.CH));
            Message resp = res.send(q);
            if (resp.getRcode() != Rcode.NOERROR) return null;
            for (Record r: resp.getSection(Section.ANSWER)) {
                if (r instanceof TXTRecord t && !t.getStrings().isEmpty()) return t.getStrings().get(0).trim();
            }
        } catch (IOException e) {
            LOGGER.debug(IT, "whoami CHAOS {} @{} failed", name, resolverIp, e);
        }
        return null;
    }

    // RESPALDO HTTP CON EL CLIENTE COMPARTIDO; ACEPTA SOLO SI EL CUERPO CUADRA CON LA FAMILIA PEDIDA
    private static String httpIp(String url, boolean v6, Settings settings) {
        try {
            String s = Http.http().send(Http.request(url)
                    .timeout(Duration.ofMillis(settings.millis(HTTP_TIMEOUT))).GET().build(), HttpResponse.BodyHandlers.ofString()).body().trim();
            if (v6 ? s.contains(":") : IpTools.isV4Literal(s)) return s;
        } catch (Exception e) {
            LOGGER.debug(IT, "HTTP public IP fallback {} failed", url, e);
        }
        return null;
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}
