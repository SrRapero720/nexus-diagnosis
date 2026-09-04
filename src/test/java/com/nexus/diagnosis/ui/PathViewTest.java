package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.MultiWan;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica que las filas pública y local del adaptador nunca intercambien sus alcances IPv6. */
class PathViewTest {
    @Test
    void localIpv6SelectsLinkLocalEvenWhenTheGlobalAddressArrivesFirst() {
        IphlpUnicast global = new IphlpUnicast("2806:2f0:71c0:f527::20", 64, 4, 4, 5);
        IphlpUnicast linkLocal = new IphlpUnicast("fe80::20", 64, 4, 2, 4);
        List<IphlpUnicast> addresses = List.of(global, linkLocal);

        assertEquals(linkLocal, PathView.bestV6(addresses, false));
        assertEquals(global, PathView.bestV6(addresses, true));
    }

    @Test
    void localIpv6DoesNotFallBackToGlobalOrUla() {
        List<IphlpUnicast> addresses = List.of(
                new IphlpUnicast("2806:2f0:71c0:f527::20", 64, 4, 4, 5),
                new IphlpUnicast("fd00::20", 64, 4, 4, 5));

        assertNull(PathView.bestV6(addresses, false));
    }

    @Test
    void multiWanEvidenceBelongsToEachAdapterIncludingTheNonPreferredOne() {
        AdapterHeaderModel.Adapter ethernet = adapter(7, "192.168.1.20", "192.168.1.1", true);
        AdapterHeaderModel.Adapter wifi = adapter(8, "192.168.2.20", "192.168.2.1", false);
        MultiWan.Path one = path(ethernet, List.of(new MultiWan.Exit("8.8.8.8", 24)));
        MultiWan.Path three = path(wifi, List.of(new MultiWan.Exit("8.8.8.9", 8),
                new MultiWan.Exit("9.9.9.9", 8), new MultiWan.Exit("1.1.1.1", 8)));
        MultiWan.Result result = new MultiWan.Result(List.of(one, three));

        assertEquals(one, PathView.multiWanPath(result, ethernet));
        assertFalse(PathView.multiWanPath(result, ethernet).multipleEgress());
        assertEquals(three, PathView.multiWanPath(result, wifi));
        assertTrue(PathView.multiWanPath(result, wifi).multipleEgress());
    }

    @Test
    void multiWanEvidenceExpiresWhenTheAddressOrGatewayChanges() {
        AdapterHeaderModel.Adapter original = adapter(7, "192.168.1.20", "192.168.1.1", true);
        MultiWan.Result result = new MultiWan.Result(List.of(path(original, List.of(new MultiWan.Exit("8.8.8.8", 24)))));

        assertNull(PathView.multiWanPath(result, adapter(7, "192.168.1.21", "192.168.1.1", true)));
        assertNull(PathView.multiWanPath(result, adapter(7, "192.168.1.20", "192.168.1.2", true)));
        assertNull(PathView.multiWanPath(result, adapter(8, "192.168.1.20", "192.168.1.1", true)));
    }

    private static MultiWan.Path path(AdapterHeaderModel.Adapter row, List<MultiWan.Exit> exits) {
        AdapterFacts.Nic nic = row.nic();
        return new MultiWan.Path(new MultiWan.Candidate(nic.friendly(), nic.guid(), nic.ifIndex(),
                nic.unicastV4().getFirst().ip(), nic.gatewayV4()), exits, 24, 24, 3);
    }

    private static AdapterHeaderModel.Adapter adapter(int index, String ip, String gateway, boolean preferred) {
        AdapterFacts.Nic nic = new AdapterFacts.Nic("NIC " + index, "NIC", "AA", "{" + index + "}",
                AdapterFacts.Category.ETHERNET, true, 6, index, index, 1000, 1000, 1500, 1500, 10, 10,
                true, gateway, "", List.of(new IphlpUnicast(ip, 24, 4, 0, 0)), List.of(),
                List.of(), List.of(), gateway, "");
        IphlpRoute route = new IphlpRoute("0.0.0.0", 0, gateway, index, 10, false);
        return new AdapterHeaderModel.Adapter(nic.guid(), nic, null, null, null, null, List.of(), List.of(route),
                AdapterHeaderModel.Category.ETHERNET, preferred, false, preferred ? route : null, null);
    }
}
