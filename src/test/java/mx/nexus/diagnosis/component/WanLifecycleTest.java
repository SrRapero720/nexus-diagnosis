package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.WanPath;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

// CICLO DE VIDA DE UNA WAN: VIVE MIENTRAS SU RAMA EXISTA, SU IP PUBLICA SE REEMPLAZA Y EL TIEMPO NO LA ENVEJECE.
class WanLifecycleTest {
    private static final Wan.Connection CONNECTION = new Wan.Connection("Ethernet", "{nic}", 7,
            Ip.parse("192.168.1.20"), Ip.parse("192.168.1.1"));
    private static final String FIRST = "path:7:first", SECOND = "path:7:second";
    private static final long DAY = 24 * 60 * 60_000L;

    @Test
    void eachFlowPairsItsOwnPublicIpWithTheBranchItTraversed() {
        try (WanValidator validator = new WanValidator()) {
            List<Wan> wans = wans(validator.ingest(round(trace(41001, "8.8.8.8", "192.168.1.1", "192.168.2.1"),
                    trace(41002, "9.9.9.9", "192.168.1.1", "192.168.3.1"), trace(41003, "1.1.1.1")), frame(), 100));

            assertEquals(Map.of(Ip.parse("1.1.1.1"), "", Ip.parse("8.8.8.8"), FIRST, Ip.parse("9.9.9.9"), SECOND),
                    Map.of(wans.get(0).publicIp(), wans.get(0).branchId(), wans.get(1).publicIp(), wans.get(1).branchId(),
                            wans.get(2).publicIp(), wans.get(2).branchId()));
            Wan routed = wans.stream().filter(wan -> wan.branchId().equals(FIRST)).findFirst().orElseThrow();
            assertEquals(Ip.parse("192.168.2.1"), routed.hop());
            assertEquals(CONNECTION, routed.connection());
            assertNull(wans.stream().filter(wan -> wan.branchId().isEmpty()).findFirst().orElseThrow().hop());
            assertTrue(wans.stream().allMatch(wan -> wan.validatedAt() == 100 && wan.rounds() == 1 && wan.flows() == 1));
        }
    }

    @Test
    void silentAndPartialRoundsNeverRemoveOrAgeAWan() {
        try (WanValidator validator = new WanValidator()) {
            validator.ingest(round(trace(41001, "8.8.8.8", "192.168.2.1"), trace(41002, "9.9.9.9", "192.168.3.1"),
                    trace(41003, "1.1.1.1")), frame(), 100);
            List<Wan> silent = wans(validator.ingest(partial(), frame(), 100 + DAY));
            assertEquals(3, silent.size());
            assertTrue(silent.stream().allMatch(wan -> wan.validatedAt() == 100), "a silent round is not a validation");

            List<Wan> refreshed = wans(validator.ingest(partial(trace(41001, "8.8.8.8", "192.168.2.1"),
                    new WanValidator.Trace(41004, null, List.of(Ip.parse("192.168.3.1")))), frame(), 200 + DAY));
            assertEquals(3, refreshed.size());
            Wan first = refreshed.stream().filter(wan -> wan.branchId().equals(FIRST)).findFirst().orElseThrow();
            assertEquals(200 + DAY, first.validatedAt());
            assertEquals(2, first.rounds());
            assertEquals(100, refreshed.stream().filter(wan -> wan.branchId().equals(SECOND)).findFirst().orElseThrow().validatedAt());
            assertEquals(Ip.parse("1.1.1.1"), refreshed.stream().filter(wan -> wan.branchId().isEmpty()).findFirst().orElseThrow().publicIp());

            List<Wan> added = wans(validator.ingest(partial(trace(41001, "8.8.4.4", "192.168.2.1"), trace(41005, "1.0.0.1")),
                    frame(), 300 + DAY));
            assertEquals(List.of(Ip.parse("1.0.0.1"), Ip.parse("1.1.1.1")), added.stream().filter(wan -> wan.branchId().isEmpty())
                    .map(Wan::publicIp).toList(), "a partial round adds without removing");
            assertEquals(List.of(Ip.parse("8.8.4.4"), Ip.parse("8.8.8.8")), added.stream().filter(wan -> wan.branchId().equals(FIRST))
                    .map(Wan::publicIp).toList());
        }
    }

    @Test
    void aBranchThatChangesItsPublicIpIsUpdatedInPlace() {
        try (WanValidator validator = new WanValidator()) {
            validator.ingest(round(trace(41001, "8.8.8.8", "192.168.2.1")), frame(), 100);
            validator.ingest(partial(trace(41001, "8.8.4.4", "192.168.2.1")), frame(), 150);
            List<Wan> changed = wans(validator.ingest(round(trace(41001, "8.8.4.4", "192.168.2.1")), frame(), 200));

            assertEquals(1, changed.size());
            assertEquals(FIRST, changed.getFirst().branchId());
            assertEquals(Ip.parse("8.8.4.4"), changed.getFirst().publicIp());
            assertEquals(2, changed.getFirst().rounds());
            assertEquals(200, changed.getFirst().validatedAt());
            assertEquals(1, wans(validator.ingest(round(trace(41001, "8.8.8.8", "192.168.2.1")), frame(), 300)).getFirst().rounds(),
                    "a public IP the branch abandoned starts its count again");
        }
    }

    @Test
    void aNatPoolCanShareOneBranchAndACompleteRoundReplacesItsSet() {
        try (WanValidator validator = new WanValidator()) {
            List<Wan> pool = wans(validator.ingest(round(trace(41001, "8.8.8.8", "192.168.2.1"),
                    trace(41002, "9.9.9.9", "192.168.2.1"), trace(41003, "9.9.9.9", "192.168.2.1")), frame(), 100));
            assertEquals(2, pool.size());
            assertTrue(pool.stream().allMatch(wan -> wan.branchId().equals(FIRST)));
            assertEquals(2, pool.stream().filter(wan -> wan.publicIp().equals(Ip.parse("9.9.9.9"))).findFirst().orElseThrow().flows());
            assertFalse(new WanPath(CONNECTION, pool, 24, 24, 3).multipleEgress(), "one branch whose second IP saw one flow is one WAN");

            List<Wan> next = wans(validator.ingest(round(trace(41002, "9.9.9.9", "192.168.2.1")), frame(), 200));
            assertEquals(List.of(Ip.parse("9.9.9.9")), next.stream().map(Wan::publicIp).toList());
            assertEquals(2, next.getFirst().rounds());
        }
    }

    @Test
    void branchlessExitsAreReplacedByTheNextCompleteRoundAndNeverDuplicateARoutedExit() {
        try (WanValidator validator = new WanValidator()) {
            validator.ingest(round(trace(41001, "1.1.1.1")), frame(), 100);
            assertEquals(List.of(Ip.parse("1.0.0.1")), wans(validator.ingest(round(trace(41001, "1.0.0.1")), frame(), 200))
                    .stream().map(Wan::publicIp).toList());
            List<Wan> routed = wans(validator.ingest(partial(trace(41002, "1.0.0.1", "192.168.2.1"), trace(41003, "1.0.0.1")),
                    frame(), 300));
            assertEquals(1, routed.size(), "the same public IP without an observed route adds nothing to its branch");
            assertEquals(FIRST, routed.getFirst().branchId());
        }
    }

    @Test
    void aRetiredBranchRemovesItsWanWhileBranchlessExitsStayOnTheConnection() {
        try (WanValidator validator = new WanValidator()) {
            validator.ingest(round(trace(41001, "8.8.8.8", "192.168.2.1"), trace(41002, "9.9.9.9", "192.168.3.1"),
                    trace(41003, "1.1.1.1")), frame(), 100);
            NetworkMap.Frame retired = new NetworkMap.Frame(frame().nodes().stream().filter(node -> !node.id().equals(FIRST)).toList(), Set.of());

            List<Wan> kept = wans(validator.retain(retired));
            assertEquals(List.of(Ip.parse("1.1.1.1"), Ip.parse("9.9.9.9")), kept.stream().map(Wan::publicIp).toList());
            assertEquals(kept, wans(validator.retain(retired)));
        }
    }

    @Test
    void contextResetAndVanishedConnectionsForgetTheirWans() {
        try (WanValidator validator = new WanValidator()) {
            validator.ingest(round(trace(41001, "8.8.8.8", "192.168.2.1")), frame(), 100);
            Wan.Connection other = new Wan.Connection("Wi-Fi", "{wifi}", 8, Ip.parse("10.0.0.20"), Ip.parse("10.0.0.1"));
            assertTrue(validator.ingest(new WanValidator.Round(List.of(other), List.of()), frame(), 200).isEmpty());

            validator.ingest(round(trace(41001, "8.8.8.8", "192.168.2.1")), frame(), 300);
            assertEquals(1, validator.retain(frame()).size());
            validator.reset();
            assertTrue(validator.retain(frame()).isEmpty());
        }
    }

    @Test
    void theSamePublicIpThroughTwoBranchesIsTwoDirectObservations() {
        try (WanValidator validator = new WanValidator()) {
            List<Wan> wans = wans(validator.ingest(round(trace(41001, "8.8.8.8", "192.168.2.1"),
                    trace(41002, "8.8.8.8", "192.168.3.1")), frame(), 100));
            assertEquals(List.of(FIRST, SECOND), wans.stream().map(Wan::branchId).toList());
            assertTrue(wans.stream().allMatch(wan -> wan.publicIp().equals(Ip.parse("8.8.8.8"))));
            assertTrue(new WanPath(CONNECTION, wans, 24, 24, 3).multipleEgress(), "two private branches are two routes");
        }
    }

    @Test
    void aSourceClaimedByTwoConnectionsNeverCorrelatesABranch() {
        Wan.Connection vpn = new Wan.Connection("VPN", "{vpn}", 59, CONNECTION.source(), Ip.parse("172.31.1.1"));
        try (WanValidator validator = new WanValidator()) {
            List<WanPath> paths = validator.ingest(new WanValidator.Round(List.of(CONNECTION, vpn), List.of(
                    sample(CONNECTION, 24, trace(41001, "8.8.8.8", "192.168.2.1")),
                    sample(vpn, 24, trace(41002, "9.9.9.9", "192.168.3.1")))), frame(), 100);
            assertEquals(Set.of(CONNECTION.source()), WanValidator.ambiguousSources(new WanValidator.Round(List.of(CONNECTION, vpn), List.of())));
            assertEquals(2, wans(paths).size());
            assertTrue(wans(paths).stream().allMatch(wan -> wan.branchId().isEmpty() && wan.hop() == null));
        }
    }

    @Test
    void correlationSkipsTheGatewayLocalHostsAndPppAliasAndKeepsTheDeepestWanOfTheChain() {
        Wan.Connection vpn = new Wan.Connection("VPN", "vpn", 59, Ip.parse("192.168.0.201"), Ip.parse("172.31.1.1"));
        Segment root = new Segment("vpn:59:vpn", "", null, "VPN", Segment.Kind.VPN, Segment.Layout.CHAIN, 0,
                List.of(new Device(Ip.parse("192.168.0.201"), null, false, null, null)), "", "");
        Segment known = branch("path:59:known", root.id(), "192.168.100.1", 1);
        Segment ont = branch("path:59:known/ont", known.id(), "192.168.200.1", 2);
        NetworkMap.Frame vpnFrame = new NetworkMap.Frame(List.of(root, known, ont), Set.of(), Map.of(59, Ip.parse("10.160.129.226")));

        assertEquals(new WanValidator.Branch(Ip.parse("192.168.200.1"), ont.id()), WanValidator.correlate(vpnFrame, vpn,
                ips("172.31.1.1", "10.160.129.226", "192.168.100.1", "192.168.200.1", "10.0.12.130")));
        assertEquals(new WanValidator.Branch(Ip.parse("192.168.100.1"), known.id()), WanValidator.correlate(vpnFrame, vpn,
                ips("172.31.1.1", "192.168.100.1")));
        assertNull(WanValidator.correlate(vpnFrame, vpn, ips("172.31.1.1", "192.168.0.201")));
        Segment sibling = branch("path:59:other", root.id(), "192.168.101.1", 3);
        assertNull(WanValidator.correlate(new NetworkMap.Frame(List.of(root, known, sibling), Set.of()), vpn,
                ips("192.168.100.1", "192.168.101.1")), "two unrelated branches on one route are ambiguous");
    }

    @Test
    void aSharedRouterBeforeTheForkIsNeverTheWanOfEveryBranch() {
        Segment root = new Segment("lan:7:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "Router",
                Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of(), "", "");
        Segment trunk = new Segment("path:7:trunk", root.id(), Prefix.parse("192.168.5.0/24"), "Router 2", Segment.Kind.UPSTREAM_ROUTER,
                Segment.Layout.CHAIN, 1, List.of(new Device(Ip.parse("192.168.5.1"), null, true, null, null)), "", "");
        NetworkMap.Frame forked = new NetworkMap.Frame(List.of(root, trunk, branch("path:7:trunk/a", trunk.id(), "192.168.2.1", 2),
                branch("path:7:trunk/b", trunk.id(), "192.168.3.1", 3)), Set.of());
        try (WanValidator validator = new WanValidator()) {
            List<Wan> wans = wans(validator.ingest(round(trace(41001, "8.8.8.8", "192.168.1.1", "192.168.5.1", "192.168.2.1"),
                    trace(41002, "9.9.9.9", "192.168.1.1", "192.168.5.1", "192.168.3.1")), forked, 100));
            assertEquals(List.of("path:7:trunk/a", "path:7:trunk/b"), wans.stream().map(Wan::branchId).toList());
            assertEquals(List.of(Ip.parse("192.168.2.1"), Ip.parse("192.168.3.1")), wans.stream().map(Wan::hop).toList());
        }
    }

    @Test
    void partialRoundsAddWithoutBoundButTheListKeepsTheMostRecentlyValidated() {
        try (WanValidator validator = new WanValidator()) {
            for (int index = 0; index < 70; index++)
                validator.ingest(partial(trace(41001, "8.8.8." + (index + 1))), frame(), 100 + index);
            List<Wan> kept = wans(validator.retain(frame()));
            assertEquals(64, kept.size());
            assertTrue(kept.stream().allMatch(wan -> wan.validatedAt() >= 106), "the six oldest validations make room");
        }
    }

    @Test
    void aBranchlessExitAttachesAsSoonAsTheMapPublishesTheBranchItsFlowTraversed() {
        Segment root = new Segment("lan:7:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "Router",
                Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of(), "", "");
        try (WanValidator validator = new WanValidator()) {
            Wan early = wans(validator.ingest(round(trace(41001, "8.8.8.8", "192.168.1.1", "192.168.2.1")),
                    new NetworkMap.Frame(List.of(root), Set.of()), 100)).getFirst();
            assertTrue(early.branchId().isEmpty());
            Wan attached = wans(validator.retain(frame())).getFirst();
            assertEquals(FIRST, attached.branchId());
            assertEquals(Ip.parse("192.168.2.1"), attached.hop());
            assertEquals(early.validatedAt(), attached.validatedAt(), "attaching is not a new validation");
            assertEquals(early.rounds(), attached.rounds());
        }
    }

    private static List<Wan> wans(List<WanPath> paths) {
        return paths.stream().flatMap(path -> path.wans().stream()).toList();
    }

    // RONDA CON COBERTURA SUFICIENTE: 24 FLUJOS ESTABLES HACIA TRES SERVIDORES
    private static WanValidator.Round round(WanValidator.Trace... traces) {
        return new WanValidator.Round(List.of(CONNECTION), List.of(sample(CONNECTION, 24, traces)));
    }

    // RONDA PARCIAL: SOLO RESPONDIERON LOS FLUJOS DADOS
    private static WanValidator.Round partial(WanValidator.Trace... traces) {
        return new WanValidator.Round(List.of(CONNECTION), List.of(sample(CONNECTION, traces.length, traces)));
    }

    private static WanValidator.Sample sample(Wan.Connection connection, int answered, WanValidator.Trace... traces) {
        return new WanValidator.Sample(connection, List.of(traces), List.of(), List.of(), 24, answered, 3);
    }

    private static WanValidator.Trace trace(int port, String publicIp, String... hops) {
        return new WanValidator.Trace(port, Ip.parse(publicIp), ips(hops));
    }

    private static List<Ip> ips(String... literals) {
        return Arrays.stream(literals).map(Ip::parse).toList();
    }

    private static NetworkMap.Frame frame() {
        Segment root = new Segment("lan:7:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "Router",
                Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0, List.of(), "", "");
        return new NetworkMap.Frame(List.of(root, branch(FIRST, root.id(), "192.168.2.1", 1),
                branch(SECOND, root.id(), "192.168.3.1", 2)), Set.of());
    }

    private static Segment branch(String id, String parent, String ip, int order) {
        return new Segment(id, parent, Ip.parse(ip), "WAN" + order, Segment.Kind.WAN, Segment.Layout.BRANCH, order,
                List.of(new Device(Ip.parse(ip), null, true, null, null)), "", "");
    }
}
