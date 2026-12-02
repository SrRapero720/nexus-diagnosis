package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.BoundedCache;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.util.function.Function;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

/** Identidad externa real de esta máquina. La caché asnOf también resuelve el ASN de los saltos de la topología. */
public final class IdentityProbe {
    private static final Marker IT = MarkerManager.getMarker(IdentityProbe.class.getSimpleName());

    // SOLO LOS DATOS COMPLETOS SE RETIENEN; UN FALLO TEMPORAL DE DNS DEBE PODER RECUPERARSE.
    private static final BoundedCache<Ip, Asn> ASN_CACHE = new BoundedCache<>(1024);

    private IdentityProbe() {}

    /** Arma la identidad completa, es bloqueante (DNS y HTTP) y debe llamarse en un hilo de fondo. */
    public static PublicIdentity identity() {
        Ip v4 = publicV4();
        Ip v6 = publicV6();
        Asn asnV4 = asnOf(v4);
        Asn asnV6 = asnOf(v6);
        Rdap.Info rdap = Rdap.of(v4);
        if (rdap == null) rdap = Rdap.of(v6);
        String rdapOrg = rdap != null ? rdap.best() : null;
        // MEJOR ROTULO ISP: ORG DE RDAP POR ENCIMA DEL NOMBRE DE AS (CYMRU)
        String cymruName = asnV4 != null ? asnV4.name() : asnV6 != null ? asnV6.name() : null;
        String isp = rdapOrg != null && !rdapOrg.isBlank() ? rdapOrg : cymruName;
        String source = (asnV4 != null || asnV6 != null ? "cymru" : "dns")
                + (rdapOrg != null ? "+rdap" : "");
        PublicIdentity id = new PublicIdentity(v4, v6, asnV4, asnV6, isp, source);
        LOGGER.info(IT, "Identity v4={} v6={} asnV4={} asnV6={} isp={} src={}", v4, v6, asnV4 == null ? "" : asnV4.label(),
                asnV6 == null ? "" : asnV6.label(), id.isp(), source);
        return id;
    }

    /**
     * Devuelve el ASN de una IP pública cacheado por la sesión, vía Team Cymru.
     * Devuelve null para IPs no públicas (privadas, CGNAT, documentación) o cuando ninguna fuente resuelve.
     */
    public static Asn asnOf(Ip ip) {
        return asnOf(ip, Cymru::lookup);
    }

    static Asn asnOf(Ip ip, Function<Ip, Asn> lookup) {
        if (ip == null || !ip.global()) return null;
        Ip key = ip.identity();
        Asn cached = ASN_CACHE.get(key);
        if (cached != null) return cached;
        Asn found = lookup.apply(key);
        if (found != null && found.number() > 0 && found.name() != null && !found.name().isBlank())
            ASN_CACHE.put(key, found);
        return found;
    }

    // ===================== IP PUBLICA =====================

    // v4: OpenDNS myip PRIMERO, CROSS-CHECK CON whoami.cloudflare (CHAOS), HTTP (ipify) DE RESPALDO
    private static Ip publicV4() {
        Ip od = dnsAddr(Dns.OPENDNS.primary(false), false);
        Ip cf = chaosTxt(Dns.CLOUDFLARE.primary(false));
        if (od != null && cf != null && !od.equals(cf)) {
            LOGGER.debug(IT, "public v4 mismatch OpenDNS={} Cloudflare={}", od, cf);
        }
        if (od != null && !od.v6()) return od;
        if (cf != null && !cf.v6()) return cf;
        return httpIp(Endpoint.IPIFY_V4, false);
    }

    // v6: whoami.cloudflare CHAOS SOBRE TRANSPORTE v6 (SOLO RESUELVE CON SALIDA v6), OpenDNS Y ipify DE RESPALDO
    private static Ip publicV6() {
        Ip cf = chaosTxt(Dns.CLOUDFLARE.primary(true));
        if (cf != null && cf.v6()) return cf;
        Ip od = dnsAddr(Dns.OPENDNS.primary(true), true);
        if (od != null) return od;
        return httpIp(Endpoint.IPIFY_V6, true);
    }

    // myip.opendns.com RESPONDE A/AAAA CON LA IP DESDE LA QUE LLEGO LA CONSULTA AL RESOLVER DE OPENDNS
    private static Ip dnsAddr(Ip resolver, boolean v6) {
        DnsCheck.Result r = DnsCheck.query(resolver, Endpoint.OPENDNS_MYIP.host(), v6 ? "AAAA" : "A", TIMEOUTS.identityDnsMs);
        if (r.status() == DnsCheck.Status.OK) {
            for (String a: r.answers()) {
                Ip ip = Ip.parse(a);
                if (ip != null && ip.v6() == v6) return ip;
            }
        }
        return null;
    }

    // whoami.cloudflare EN CLASE CHAOS DEVUELVE LA IP DE ORIGEN COMO TXT; null SI NO RESPONDE O NO ES UNA IP
    private static Ip chaosTxt(Ip resolver) {
        String name = Endpoint.CLOUDFLARE_WHOAMI.host();
        try {
            SimpleResolver res = DnsCheck.resolver(resolver, TIMEOUTS.identityDnsMs);
            Message q = Message.newQuery(Record.newRecord(Name.fromString(name, Name.root), Type.TXT, DClass.CH));
            Message resp = res.send(q);
            if (resp.getRcode() != Rcode.NOERROR) return null;
            for (Record r: resp.getSection(Section.ANSWER)) {
                if (r instanceof TXTRecord t && !t.getStrings().isEmpty()) return Ip.parse(t.getStrings().get(0).trim());
            }
        } catch (IOException e) {
            LOGGER.debug(IT, "whoami CHAOS {} @{} failed", name, resolver, e);
        }
        return null;
    }

    // RESPALDO HTTP CON EL CLIENTE COMPARTIDO; ACEPTA SOLO SI EL CUERPO ES UNA IP DE LA FAMILIA PEDIDA
    private static Ip httpIp(Endpoint service, boolean v6) {
        String url = "https://" + service.host();
        try {
            Ip ip = Ip.parse(Http.text(Http.request(url).GET().build()).body().trim());
            if (ip != null && ip.v6() == v6) return ip;
        } catch (Exception e) {
            LOGGER.debug(IT, "HTTP public IP fallback {} failed", url, e);
        }
        return null;
    }
}
