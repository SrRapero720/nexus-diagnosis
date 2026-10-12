package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.CachedMtu;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;
import org.junit.jupiter.api.Test;
import mx.nexus.diagnosis.nativebridge.Iphlp;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.data.Adapter;

// PRUEBA DE HUMO DEL DESCUBRIMIENTO DE PATH MTU CONTRA 1.1.1.1: EL VEREDICTO NUNCA ES NULO Y, CUANDO EL DESTINO
// RESPONDE, LA MTU CAE EN [1200,1500]. SE SALTA CON MENSAJE SI NO HAY ICMP NATIVO O SI ESTA OFFLINE.
class PmtuTest {

    @Test
    void pathMtuIsSaneOrSkips() {
        assumeTrue(IcmpEcho.available(), "native ICMP (iphlpapi) unavailable");
        Pmtu.PathMtu pm = Pmtu.discover(Dns.CLOUDFLARE.primary(false).text());
        assertNotNull(pm.verdict(), "verdict must never be null");
        assumeTrue(!Pmtu.UNKNOWN.equals(pm.verdict()), "PMTU target unreachable (offline?) — skipped");
        assertTrue(pm.mtu() >= 1200 && pm.mtu() <= 1500,
                "measured PMTU " + pm.mtu() + " (" + pm.verdict() + ") must be in [1200,1500]");
        assertFalse(pm.reason().isBlank(), "a measured PMTU must explain its evidence");
    }

    @Test
    void ipv6RefreshPopulatesTheWindowsPathCache() {
        Adapter.Snapshot adapters = AdapterFacts.capture();
        Adapter owner = adapters.nics().stream()
                .filter(nic -> nic.up() && nic.hasGlobalV6() && nic.gatewayV6() != null).findFirst().orElse(null);
        assumeTrue(owner != null, "no active adapter with global IPv6");
        Pmtu.refreshIpv6Paths(owner);
        int ifIndex = owner.index(true);
        List<Ip> anchors = Dns.ANCHORS.stream().map(anchor -> anchor.primary(true)).toList();
        List<Iphlp.IpPath> paths = Iphlp.pathSnapshot().paths().stream()
                .filter(path -> path.ifIndex() == ifIndex && anchors.stream().anyMatch(anchor -> anchor.same(path.destination()))).toList();
        assumeTrue(!paths.isEmpty(), "Windows did not retain any IPv6 PMTU anchor");
        for (Iphlp.IpPath path: paths)
            assertTrue(path.pathMtu() >= 1280 && path.pathMtu() <= 1500, "invalid IPv6 PMTU: " + path);
    }

    @Test
    void cachedPmtuBelongsToSourceAndInterfaceRatherThanAdapterLinkMtu() {
        Ip gateway = Ip.parse("192.168.1.1");
        var paths = new Iphlp.PathSnapshot(true, List.of(
                new Iphlp.IpPath(4, Ip.parse("192.168.1.2"), Ip.parse("1.1.1.1"), gateway, 1492, true),
                new Iphlp.IpPath(4, Ip.parse("192.168.1.3"), Ip.parse("8.8.8.8"), gateway, 1280, true),
                new Iphlp.IpPath(9, Ip.parse("192.168.1.2"), Ip.parse("9.9.9.9"), gateway, 1400, true)));
        CachedMtu first = Pmtu.cached(Ip.parse("192.168.1.2"), 4, paths);
        assertEquals(1492, first.minimum());
        assertTrue(first.exactSource());
        assertEquals(List.of(Ip.parse("1.1.1.1")), first.targets());
        assertEquals(1400, Pmtu.cached(Ip.parse("192.168.1.2"), 9, paths).minimum());
        CachedMtu mapping = Pmtu.cached(Ip.parse("187.191.7.29"), 4, paths);
        assertEquals(1280, mapping.minimum());
        assertFalse(mapping.exactSource());
        assertEquals(2, mapping.destinations());
    }

    @Test
    void missingEvidenceNeverBecomesAnAssumed1500BytePath() {
        Ip source = Ip.parse("192.168.1.2");
        assertNull(Pmtu.cached(source, 4, new Iphlp.PathSnapshot(false, List.of())));
        assertNull(Pmtu.cached(source, 4, new Iphlp.PathSnapshot(true, List.of())));
        // UN DESTINO DEL PROPIO ENLACE O DE DOCUMENTACION NO DESCRIBE EL CAMINO A INTERNET
        assertNull(Pmtu.cached(source, 4, new Iphlp.PathSnapshot(true, List.of(
                new Iphlp.IpPath(4, source, Ip.parse("192.168.1.1"), Ip.parse("192.168.1.1"), 1500, true),
                new Iphlp.IpPath(4, source, Ip.parse("203.0.113.9"), Ip.parse("192.168.1.1"), 1500, true)))));
    }
}
