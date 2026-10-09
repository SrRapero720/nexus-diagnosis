package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.TopologyHost;
import mx.nexus.diagnosis.model.Wan;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WanAssociationTest {
    @Test
    void helperExitsAndSilentRouteRevalidationKeepTheSameCanonicalPublicInventory() {
        try (MultiWan.Session session = new MultiWan.Session()) {
            long now = System.currentTimeMillis();
            var observed = new WanProbe.Observation(CANDIDATE, "8.8.8.8", List.of("192.168.1.1", "192.168.2.1"),
                    "stun", 41001, now, 2);
            Wan first = session.ingest(List.of(observed), frame(), now).getFirst();
            assertEquals("8.8.8.8", session.snapshot().paths().getFirst().exits().getFirst().publicIp());
            var silentRoute = new WanProbe.Observation(CANDIDATE, "8.8.8.8", List.of(), "stun", 41001, now + 1, 2);
            Wan revalidated = session.ingest(List.of(silentRoute), frame(), now + 1).getFirst();
            assertEquals(first.branchId(), revalidated.branchId());
            assertEquals(Wan.Knowledge.CORRELATED, revalidated.knowledge());
        }
    }

    private static final MultiWan.Candidate CANDIDATE =
            new MultiWan.Candidate("Ethernet", "{nic}", 7, "192.168.1.20", "192.168.1.1");

    @Test
    void threePublicExitsMapToTwoPrivateBranchesAndOneUnknown() {
        try (MultiWan.Session session = new MultiWan.Session()) {
            List<Wan> wans = session.ingest(List.of(observation("8.8.8.8", "192.168.2.1", 41001),
                    observation("9.9.9.9", "192.168.3.1", 41002),
                    new WanProbe.Observation(CANDIDATE, "1.1.1.1", List.of(), "stun", 41003, 100, 2)), frame(), 100);
            assertEquals(3, wans.size());
            assertEquals(2, wans.stream().filter(wan -> wan.knowledge() == Wan.Knowledge.CORRELATED).count());
            assertEquals(1, wans.stream().filter(wan -> wan.knowledge() == Wan.Knowledge.UNKNOWN).count());
            assertEquals(3, wans.stream().map(Wan::publicIp).distinct().count());
        }
    }

    @Test
    void natPoolMayShareOnePrivateBranchAndSilentRoundRetainsConfirmationTemporarily() {
        try (MultiWan.Session session = new MultiWan.Session()) {
            List<Wan> first = session.ingest(List.of(observation("8.8.8.8", "192.168.2.1", 41001),
                    observation("9.9.9.9", "192.168.2.1", 41002)), frame(), 100);
            assertEquals(1, first.stream().map(Wan::branchId).distinct().count());
            assertTrue(first.stream().allMatch(Wan::confirmed));
            List<Wan> silent = session.ingest(List.of(), frame(), 101);
            assertTrue(silent.stream().allMatch(Wan::confirmed));
            assertTrue(silent.stream().allMatch(wan -> wan.freshness() == Wan.Freshness.RECENT));
            assertTrue(session.ingest(List.of(), frame(), 100 + 30 * 60_000L).isEmpty());
        }
    }

    @Test
    void retiredBranchReanchorsPublicExitAsUnknownWithoutDroppingIt() {
        try (MultiWan.Session session = new MultiWan.Session()) {
            Wan correlated = session.ingest(List.of(observation("8.8.8.8", "192.168.2.1", 41001)), frame(), 100).getFirst();
            assertEquals(Wan.Knowledge.CORRELATED, correlated.knowledge());
            NetworkMap.Frame retired = new NetworkMap.Frame(List.of(frame().nodes().getFirst()), Set.of());
            Wan retained = session.reanchor(retired, 101).getFirst();
            assertEquals("8.8.8.8", retained.publicIp());
            assertEquals(Wan.Knowledge.UNKNOWN, retained.knowledge());
            assertTrue(retained.branchId().isBlank());
        }
    }

    @Test
    void conflictingBranchesForSamePublicExitRemainUnknownRegardlessOfOrder() {
        WanProbe.Observation first = observation("8.8.8.8", "192.168.2.1", 41001);
        WanProbe.Observation second = observation("8.8.8.8", "192.168.3.1", 41002);
        try (MultiWan.Session forward = new MultiWan.Session(); MultiWan.Session reverse = new MultiWan.Session()) {
            Wan a = forward.ingest(List.of(first, second), frame(), 100).getFirst();
            Wan b = reverse.ingest(List.of(second, first), frame(), 100).getFirst();
            assertEquals(Wan.Knowledge.UNKNOWN, a.knowledge());
            assertEquals(Wan.Knowledge.UNKNOWN, b.knowledge());
            assertEquals("8.8.8.8", a.publicIp());
            assertEquals(a.publicIp(), b.publicIp());
            assertTrue(a.confirmed());
            assertTrue(b.confirmed());
            assertEquals(2, a.flows());
            assertEquals(2, b.flows());
        }
    }

    private static WanProbe.Observation observation(String publicIp, String local, int port) {
        return new WanProbe.Observation(CANDIDATE, publicIp, List.of("192.168.1.1", local), "stun", port, 100, 2);
    }

    private static NetworkMap.Frame frame() {
        TopologySubnet root = new TopologySubnet("lan:7:192.168.1.0/24", "", "192.168.1.0/24", "Router",
                Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0, List.of(), "", "");
        TopologySubnet first = branch("path:7:first", root.id(), "192.168.2.1", 1);
        TopologySubnet second = branch("path:7:second", root.id(), "192.168.3.1", 2);
        return new NetworkMap.Frame(List.of(root, first, second), Set.of(root.id(), first.id(), second.id()));
    }

    private static TopologySubnet branch(String id, String parent, String ip, int order) {
        return new TopologySubnet(id, parent, ip, "WAN" + order, Topology.Kind.WAN, Topology.Layout.BRANCH, order,
                List.of(new TopologyHost(ip, "", true, "", "")), "", "");
    }
}
