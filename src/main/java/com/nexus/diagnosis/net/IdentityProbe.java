package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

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
 * respaldo; el ASN sale de la base offline GeoLite2-ASN si existe, si no de Team Cymru, y el nombre humano del
 * operador se enriquece con RDAP. La cache {@code asnOf} tambien resuelve el ASN de los saltos de la topologia.
 */
public final class IdentityProbe {
    private static final Marker IT = MarkerManager.getMarker(IdentityProbe.class.getSimpleName());
    private static final String OPENDNS_V4 = "208.67.222.222";
    private static final String OPENDNS_V6 = "2620:119:35::35";
    private static final String CF_V4 = "1.1.1.1";
    private static final String CF_V6 = "2606:4700:4700::1111";
    private static final int TIMEOUT = 2000;
    private static final String MMDB_FILE = "geolite2-asn.mmdb";

    // CACHE DE ASN COMPARTIDA (IDENTIDAD + SALTOS DE TOPOLOGIA); CENTINELA PORQUE ConcurrentHashMap NO ADMITE null
    private static final Map<String, Asn> ASN_CACHE = new ConcurrentHashMap<>();
    private static final Asn ASN_MISS = new Asn(0, null, null, null);
    // BASE OFFLINE OPCIONAL: SE INTENTA CARGAR UNA VEZ DEL DIRECTORIO DE TRABAJO
    private static volatile Mmdb mmdb;
    private static volatile boolean mmdbTried;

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
    public static Identity identity() {
        String v4 = publicV4();
        String v6 = publicV6();
        Asn asnV4 = asnOf(v4);
        Asn asnV6 = asnOf(v6);
        Rdap.Info rdap = v4 != null ? Rdap.of(v4) : null;
        if (rdap == null && v6 != null) rdap = Rdap.of(v6);
        String rdapOrg = rdap != null ? rdap.best() : null;
        // MEJOR ROTULO ISP: ORG DE RDAP POR ENCIMA DEL NOMBRE DE AS (CYMRU/MMDB)
        String cymruName = asnV4 != null ? asnV4.name() : asnV6 != null ? asnV6.name() : null;
        String isp = rdapOrg != null && !rdapOrg.isBlank() ? rdapOrg : cymruName;
        String source = (mmdb() != null ? "mmdb" : asnV4 != null || asnV6 != null ? "cymru" : "dns")
                + (rdapOrg != null ? "+rdap" : "");
        Identity id = new Identity(nz(v4), nz(v6), asnV4, asnV6, nz(isp), source);
        LOGGER.info(IT, "Identity v4={} v6={} asn={} isp={} src={}", id.publicV4(), id.publicV6(),
                id.asnLabel(), id.isp(), id.source());
        return id;
    }

    /**
     * ASN de una IP publica, cacheado por la sesion: la base offline MMDB primero (si esta cargada) y Team
     * Cymru despues. Devuelve null para IPs privadas/CGNAT o cuando ninguna fuente resuelve.
     */
    public static Asn asnOf(String ip) {
        if (ip == null || ip.isBlank() || IpTool.isPrivate(ip)) return null;
        Asn cached = ASN_CACHE.get(ip);
        if (cached != null) return cached == ASN_MISS ? null : cached;
        Asn found = null;
        Mmdb db = mmdb();
        if (db != null) found = db.lookup(ip);
        if (found == null) found = Cymru.lookup(ip);
        ASN_CACHE.put(ip, found == null ? ASN_MISS : found);
        return found;
    }

    /** Indica si la base offline GeoLite2-ASN esta cargada (indicador de presencia para X+1). */
    public static boolean offlineAsn() {
        return mmdb() != null;
    }

    // ===================== IP PUBLICA =====================

    // v4: OpenDNS myip PRIMERO, CROSS-CHECK CON whoami.cloudflare (CHAOS), HTTP (ipify) DE RESPALDO
    private static String publicV4() {
        String od = dnsAddr(OPENDNS_V4, "myip.opendns.com", "A");
        String cf = chaosTxt(CF_V4, "whoami.cloudflare");
        if (od != null && cf != null && !od.equals(cf)) {
            LOGGER.debug(IT, "public v4 mismatch OpenDNS={} Cloudflare={}", od, cf);
        }
        if (od != null && IpTool.isV4Literal(od)) return od;
        if (cf != null && IpTool.isV4Literal(cf)) return cf;
        return httpIp("https://api.ipify.org", false);
    }

    // v6: whoami.cloudflare CHAOS SOBRE TRANSPORTE v6 (SOLO RESUELVE CON SALIDA v6), OpenDNS Y ipify DE RESPALDO
    private static String publicV6() {
        String cf = chaosTxt(CF_V6, "whoami.cloudflare");
        if (cf != null && cf.contains(":")) return cf;
        String od = dnsAddr(OPENDNS_V6, "myip.opendns.com", "AAAA");
        if (od != null && od.contains(":")) return od;
        return httpIp("https://api6.ipify.org", true);
    }

    // RESUELVE A/AAAA CONTRA UN RESOLVER EXPLICITO Y DEVUELVE LA PRIMERA RESPUESTA QUE SEA UNA IP
    private static String dnsAddr(String resolverIp, String name, String type) {
        DnsCheck.Result r = DnsCheck.query(resolverIp, name, type, TIMEOUT);
        if (r.status() == DnsCheck.Status.OK) {
            for (String a: r.answers()) if (IpTool.isIp(a)) return a;
        }
        return null;
    }

    // CONSULTA TXT CLASE CHAOS (whoami.cloudflare DEVUELVE LA IP DE ORIGEN COMO TEXTO); null SI NO RESPONDE
    private static String chaosTxt(String resolverIp, String name) {
        try {
            SimpleResolver res = DnsCheck.resolver(resolverIp, TIMEOUT);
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
    private static String httpIp(String url, boolean v6) {
        try {
            String s = NetTool.http().send(HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(3)).GET().build(), HttpResponse.BodyHandlers.ofString()).body().trim();
            if (v6 ? s.contains(":") : IpTool.isV4Literal(s)) return s;
        } catch (Exception e) {
            LOGGER.debug(IT, "HTTP public IP fallback {} failed", url, e);
        }
        return null;
    }

    // ===================== MMDB OFFLINE =====================

    // CARGA PEREZOSA (UNA SOLA VEZ) DE LA BASE OFFLINE DEL DIRECTORIO DE TRABAJO; AUSENTE = SE OMITE EN SILENCIO
    private static Mmdb mmdb() {
        if (!mmdbTried) {
            synchronized (IdentityProbe.class) {
                if (!mmdbTried) {
                    mmdb = Mmdb.open(Path.of(MMDB_FILE));
                    mmdbTried = true;
                    if (mmdb == null) LOGGER.debug(IT, "no {} in working dir, ASN via Cymru only", MMDB_FILE);
                    else LOGGER.info(IT, "offline ASN database {} loaded", MMDB_FILE);
                }
            }
        }
        return mmdb;
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}
