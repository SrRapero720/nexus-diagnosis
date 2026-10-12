package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Ip;

import org.junit.jupiter.api.Test;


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
        Eyeballs.Leg ok = new Eyeballs.Leg(true, Ip.parse("1.2.3.4"), true, 20, true, 8, false);
        Eyeballs.Leg stall = new Eyeballs.Leg(true, Ip.parse("1.2.3.4"), true, 20, false, -1, true);
        Eyeballs.Leg noConn = new Eyeballs.Leg(true, Ip.parse("1.2.3.4"), false, -1, false, -1, false);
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
        assertFalse(PathVerdict.tunnelInDefaultPath(Adapter.Category.ETHERNET, "PCI"));
        assertFalse(PathVerdict.tunnelInDefaultPath(Adapter.Category.WIFI, "USB"));
        // CATEGORIA TUNNEL/OTHER (PPP, WinTun) = TUNEL
        assertTrue(PathVerdict.tunnelInDefaultPath(Adapter.Category.TUNNEL, "PCI"));
        assertTrue(PathVerdict.tunnelInDefaultPath(Adapter.Category.OTHER, "ROOT"));
        // ETHERNET SOBRE BUS ROOT (VSWITCH HYPER-V, TAP OPENVPN) = ADAPTADOR VIRTUAL
        assertTrue(PathVerdict.tunnelInDefaultPath(Adapter.Category.ETHERNET, "ROOT"));
    }
}
