package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;
import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.nativebridge.Iphlp;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;

// PRUEBA DE HUMO DEL DESCUBRIMIENTO DE PATH MTU CONTRA 1.1.1.1: EL VEREDICTO NUNCA ES NULO Y, CUANDO EL DESTINO
// RESPONDE, LA MTU CAE EN [1200,1500]. SE SALTA CON MENSAJE SI NO HAY ICMP NATIVO O SI ESTA OFFLINE.
class PmtuTest {

    @Test
    void pathMtuIsSaneOrSkips() {
        assumeTrue(IcmpEcho.available(), "native ICMP (iphlpapi) unavailable");
        Pmtu.PathMtu pm = Pmtu.discover("1.1.1.1", Settings.get());
        assertNotNull(pm.verdict(), "verdict must never be null");
        assumeTrue(!Pmtu.UNKNOWN.equals(pm.verdict()), "PMTU target unreachable (offline?) — skipped");
        assertTrue(pm.mtu() >= 1200 && pm.mtu() <= 1500,
                "measured PMTU " + pm.mtu() + " (" + pm.verdict() + ") must be in [1200,1500]");
        assertFalse(pm.reason().isBlank(), "a measured PMTU must explain its evidence");
    }

    @Test
    void ipv6RefreshPopulatesTheWindowsPathCache() {
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        AdapterFacts.Nic owner = adapters.nics().stream()
                .filter(nic -> nic.up() && nic.hasGlobalV6() && nic.hasV6Gateway()).findFirst().orElse(null);
        assumeTrue(owner != null, "no active adapter with global IPv6");
        Pmtu.refreshIpv6Paths(owner, Settings.get());
        int ifIndex = owner.ipv6IfIndex() > 0 ? owner.ipv6IfIndex() : owner.ifIndex();
        List<String> anchors = List.of("2606:4700:4700::1111", "2001:4860:4860::8888", "2620:fe::fe");
        List<Iphlp.IpPath> paths = Iphlp.pathSnapshot().paths().stream()
                .filter(path -> path.ifIndex() == ifIndex
                        && anchors.stream().anyMatch(anchor -> IpTools.sameIp(anchor, path.destination()))).toList();
        assumeTrue(!paths.isEmpty(), "Windows did not retain any IPv6 PMTU anchor");
        for (Iphlp.IpPath path: paths)
            assertTrue(path.pathMtu() >= 1280 && path.pathMtu() <= 1500, "invalid IPv6 PMTU: " + path);
    }
}
