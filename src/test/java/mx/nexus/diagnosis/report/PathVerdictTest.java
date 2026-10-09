package mx.nexus.diagnosis.report;

import java.util.List;

import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.TopologyUpstream;
import org.junit.jupiter.api.Test;

import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.DualStack;
import mx.nexus.diagnosis.backend.Eyeballs;
import mx.nexus.diagnosis.backend.Pmtu;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

// PRUEBA MAPEO PURO DE NOTAS, PMTU, DOBLE PILA, HAPPY EYEBALLS, PPPOE, CONTROLADOR Y CONTADORES.
// INCLUYE CONGESTIÓN WI-FI, CRITERIOS CGNAT Y CORRELACIÓN DE RUTA/ADAPTADOR PARA TÚNELES.
class PathVerdictTest {

    // ===================== BUFFERBLOAT =====================

    @Test
    void gradeStateCoversScale() {
        assertEquals(State.GOOD, PathVerdict.gradeState("A+"));
        assertEquals(State.GOOD, PathVerdict.gradeState("A"));
        assertEquals(State.GOOD, PathVerdict.gradeState("B"));
        assertEquals(State.AMBER, PathVerdict.gradeState("C"));
        assertEquals(State.BAD, PathVerdict.gradeState("D"));
        assertEquals(State.BAD, PathVerdict.gradeState("F"));
        assertEquals(State.NEUTRAL, PathVerdict.gradeState("N/A"));
        assertEquals(State.NEUTRAL, PathVerdict.gradeState(null));
    }

    // ===================== PMTU =====================

    @Test
    void pmtuStateAndText() {
        assertEquals(State.GOOD, PathVerdict.pmtuState(new Pmtu.PathMtu(1500, Pmtu.CLEAN, "1.1.1.1"), 1500));
        assertEquals(State.GOOD, PathVerdict.pmtuState(new Pmtu.PathMtu(1492, Pmtu.REDUCED, "1.1.1.1"), 1500));
        assertEquals(State.GOOD, PathVerdict.pmtuState(new Pmtu.PathMtu(1400, Pmtu.REDUCED, "1.1.1.1"), 1500));
        assertEquals(State.GOOD, PathVerdict.pmtuState(new Pmtu.PathMtu(1400, Pmtu.REDUCED, "1.1.1.1"), 1400));
        assertEquals(State.AMBER, PathVerdict.pmtuState(new Pmtu.PathMtu(1240, Pmtu.REDUCED, "1.1.1.1"), 1500));
        assertEquals(State.AMBER, PathVerdict.pmtuState(new Pmtu.PathMtu(1500, Pmtu.CLEAN, "1.1.1.1"), 1400));
        assertEquals(State.BAD, PathVerdict.pmtuState(new Pmtu.PathMtu(1400, Pmtu.BLACK_HOLE, "1.1.1.1"), 1500));
        assertEquals(State.NEUTRAL, PathVerdict.pmtuState(new Pmtu.PathMtu(0, Pmtu.UNKNOWN, "1.1.1.1"), 1500));
        assertEquals(State.NEUTRAL, PathVerdict.pmtuState(null, 1500));
        assertTrue(PathVerdict.pmtuText(new Pmtu.PathMtu(1400, Pmtu.BLACK_HOLE, "1.1.1.1"), 1500).toLowerCase().contains("agujero"));
    }

    @Test
    void pppoeHintFiresOnlyOnReducedV6Below() {
        Pmtu.PathMtu reduced = new Pmtu.PathMtu(1492, Pmtu.REDUCED, "1.1.1.1");
        // MTU v4 1500 / v6 1492 CON PMTU 1492 REDUCED = FIRMA PPPoE (CASO REAL DE ESTA MAQUINA)
        assertTrue(PathVerdict.pppoeHint(1500, 1492, reduced).contains("PPPoE"));
        // RUTA LIMPIA (NO REDUCED) NO ES PPPoE
        assertNull(PathVerdict.pppoeHint(1500, 1500, new Pmtu.PathMtu(1500, Pmtu.CLEAN, "1.1.1.1")));
        // AGUJERO NEGRO NO ES LA FIRMA PPPoE
        assertNull(PathVerdict.pppoeHint(1500, 1492, new Pmtu.PathMtu(1400, Pmtu.BLACK_HOLE, "1.1.1.1")));
        assertNull(PathVerdict.pppoeHint(1500, 1492, null));
    }

    // ===================== DOBLE PILA / EYEBALLS =====================

    @Test
    void dualStackStateMapsVerdicts() {
        assertEquals(State.GOOD, PathVerdict.dualStackState(DualStack.Verdict.DUAL_OK));
        assertEquals(State.BAD, PathVerdict.dualStackState(DualStack.Verdict.V6_BROKEN));
        assertEquals(State.NEUTRAL, PathVerdict.dualStackState(DualStack.Verdict.V4_ONLY));
        assertEquals(State.AMBER, PathVerdict.dualStackState(DualStack.Verdict.V6_ONLY));
        assertEquals(State.AMBER, PathVerdict.dualStackState(DualStack.Verdict.V4_BROKEN));
        assertEquals(State.NEUTRAL, PathVerdict.dualStackState(null));
    }

    @Test
    void eyeStateSurfacesTlsStall() {
        assertEquals(State.GOOD, PathVerdict.eyeState(Eyeballs.Verdict.V6_OK));
        assertEquals(State.AMBER, PathVerdict.eyeState(Eyeballs.Verdict.V6_SLOW));
        assertEquals(State.BAD, PathVerdict.eyeState(Eyeballs.Verdict.V6_TLS_STALL));
        assertEquals(State.BAD, PathVerdict.eyeState(Eyeballs.Verdict.V6_CONNECT_FAIL));
        assertEquals(State.NEUTRAL, PathVerdict.eyeState(Eyeballs.Verdict.NO_V6));
        assertTrue(PathVerdict.eyeText(Eyeballs.Verdict.V6_TLS_STALL).contains("atasca"));
    }

    @Test
    void legTextAndStateByLifecycle() {
        Eyeballs.Leg ok = new Eyeballs.Leg(true, "1.2.3.4", true, 20, true, 8, false);
        Eyeballs.Leg stall = new Eyeballs.Leg(true, "1.2.3.4", true, 20, false, -1, true);
        Eyeballs.Leg noConn = new Eyeballs.Leg(true, "1.2.3.4", false, -1, false, -1, false);
        Eyeballs.Leg unres = new Eyeballs.Leg(false, null, false, -1, false, -1, false);
        assertEquals(State.GOOD, PathVerdict.legState(ok));
        assertTrue(PathVerdict.legText(ok).contains("TLS correcto"));
        assertEquals(State.BAD, PathVerdict.legState(stall));
        assertTrue(PathVerdict.legText(stall).contains("atasco"));
        assertEquals(State.BAD, PathVerdict.legState(noConn));
        assertEquals(State.NEUTRAL, PathVerdict.legState(unres));
        assertEquals("—", PathVerdict.legText(unres));
    }

    // ===================== NIC =====================

    @Test
    void driverYearParsesDateFormats() {
        assertEquals(2023, PathVerdict.driverYear("4-17-2023"));
        assertEquals(2019, PathVerdict.driverYear("2019"));
        assertEquals(2023, PathVerdict.driverYear("2023-04-17"));
        assertEquals(-1, PathVerdict.driverYear("3.1.8.0"));
        assertEquals(-1, PathVerdict.driverYear(""));
        assertEquals(-1, PathVerdict.driverYear(null));
    }

    @Test
    void driverOutdatedOnlyBeyondThreshold() {
        // 2019 EN 2026 = 7 AÑOS > 3 => DESACTUALIZADO (CASO REALTEK GbE); 2023 = 3 AÑOS => VIGENTE (MARVELL)
        assertTrue(PathVerdict.driverOutdated("4-17-2019", 2026, PathVerdict.MAX_DRIVER_AGE));
        assertFalse(PathVerdict.driverOutdated("4-17-2023", 2026, PathVerdict.MAX_DRIVER_AGE));
        assertFalse(PathVerdict.driverOutdated("", 2026, PathVerdict.MAX_DRIVER_AGE));
        assertEquals(State.AMBER, PathVerdict.driverState("4-17-2019", 2026));
        assertEquals(State.GOOD, PathVerdict.driverState("4-17-2023", 2026));
        assertEquals(State.NEUTRAL, PathVerdict.driverState("", 2026));
    }

    @Test
    void counterStateByRateThenTotal() {
        assertEquals(State.GOOD, PathVerdict.counterState(0, 0, 0, 0, 0, 0, 0, 0));
        assertEquals(State.BAD, PathVerdict.counterState(0, 2, 0, 0, 5, 9, 0, 0));
        assertEquals(State.AMBER, PathVerdict.counterState(0, 0, 0, 0, 3, 0, 0, 0));
    }

    @Test
    void mediaAndBusHelpers() {
        assertEquals(State.GOOD, PathVerdict.mediaState(1));
        assertEquals(State.BAD, PathVerdict.mediaState(2));
        assertEquals(State.NEUTRAL, PathVerdict.mediaState(0));
        assertTrue(PathVerdict.physicalBus("PCI"));
        assertTrue(PathVerdict.physicalBus("usb"));
        assertFalse(PathVerdict.physicalBus("ROOT"));
        assertFalse(PathVerdict.physicalBus(null));
    }

    // ===================== WIFI =====================

    @Test
    void congestionStateByOverlapCount() {
        assertEquals(State.GOOD, PathVerdict.congestionState(0));
        assertEquals(State.AMBER, PathVerdict.congestionState(1));
        assertEquals(State.AMBER, PathVerdict.congestionState(2));
        assertEquals(State.BAD, PathVerdict.congestionState(3));
    }

    // ===================== CGNAT =====================

    @Test
    void cgnatCriterionTextNamesEachRule() {
        assertTrue(PathVerdict.cgnatCriterionText(TopologyUpstream.CgnatCriterion.SHARED_RANGE).contains("100.64"));
        assertTrue(PathVerdict.cgnatCriterionText(TopologyUpstream.CgnatCriterion.PRIVATE_LAYERS).contains("NAT"));
        assertTrue(PathVerdict.cgnatCriterionText(TopologyUpstream.CgnatCriterion.SAME_ASN).contains("(c)"));
    }

    // ===================== TUNEL / RUTA POR DEFECTO =====================

    @Test
    void tunnelInDefaultPathByCategoryOrRootBus() {
        // NIC FISICO: ETHERNET/WIFI SOBRE PCI/USB = SIN TUNEL
        assertFalse(PathVerdict.tunnelInDefaultPath(AdapterFacts.Category.ETHERNET, "PCI"));
        assertFalse(PathVerdict.tunnelInDefaultPath(AdapterFacts.Category.WIFI, "USB"));
        // CATEGORIA TUNNEL/OTHER (PPP, WinTun) = TUNEL
        assertTrue(PathVerdict.tunnelInDefaultPath(AdapterFacts.Category.TUNNEL, "PCI"));
        assertTrue(PathVerdict.tunnelInDefaultPath(AdapterFacts.Category.OTHER, "ROOT"));
        // ETHERNET SOBRE BUS ROOT (VSWITCH HYPER-V, TAP OPENVPN) = ADAPTADOR VIRTUAL
        assertTrue(PathVerdict.tunnelInDefaultPath(AdapterFacts.Category.ETHERNET, "ROOT"));
    }

    @Test
    void defaultPathNicPicksLowestMetricDefaultRoute() {
        AdapterFacts.Nic phys = nic(10, AdapterFacts.Category.ETHERNET);
        AdapterFacts.Nic virt = nic(20, AdapterFacts.Category.TUNNEL);
        // DOS RUTAS POR DEFECTO v4: LA VIRTUAL CON MENOR METRICA GANA (RUTA ACTIVA)
        List<IphlpRoute> routes = List.of(
                new IphlpRoute("0.0.0.0", 0, "10.0.0.1", 10, 100, false),
                new IphlpRoute("0.0.0.0", 0, "0.0.0.0", 20, 5, false));
        AdapterFacts.Snapshot snap = new AdapterFacts.Snapshot(List.of(phys, virt), phys, routes);
        assertEquals(20, PathVerdict.defaultPathNic(snap).ifIndex());
    }

    private static AdapterFacts.Nic nic(int ifIndex, AdapterFacts.Category cat) {
        return new AdapterFacts.Nic("nic" + ifIndex, "nic" + ifIndex, "00:00:00:00:00:00",
                "{00000000-0000-0000-0000-000000000000}", cat, true, 6,
                ifIndex, ifIndex, 0, 0, 1500, 1500, 0, 0, false, "", "",
                List.of(), List.of(), List.of(), List.of(), "", "", false, false);
    }
}
