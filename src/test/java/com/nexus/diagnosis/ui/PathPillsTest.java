package com.nexus.diagnosis.ui;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.DualStack;
import com.nexus.diagnosis.net.Eyeballs;
import com.nexus.diagnosis.net.Iphlp;
import com.nexus.diagnosis.net.Pmtu;
import com.nexus.diagnosis.net.Topology;
import com.nexus.diagnosis.ui.DnsPills.State;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Prueba pura (sin GUI) del mapeo de veredictos de ruta y enlace: cortes de nota, veredictos PMTU/doble
 * pila/eyeballs, la firma PPPoE, el año y la antigüedad de driver, la salud por contadores, la congestión
 * WiFi, los criterios CGNAT y la correlación ruta→adaptador para el veredicto de túnel.
 */
class PathPillsTest {

    // ===================== BUFFERBLOAT =====================

    @Test
    void gradeStateCoversScale() {
        assertEquals(State.GOOD, PathPills.gradeState("A+"));
        assertEquals(State.GOOD, PathPills.gradeState("A"));
        assertEquals(State.GOOD, PathPills.gradeState("B"));
        assertEquals(State.AMBER, PathPills.gradeState("C"));
        assertEquals(State.BAD, PathPills.gradeState("D"));
        assertEquals(State.BAD, PathPills.gradeState("F"));
        assertEquals(State.NEUTRAL, PathPills.gradeState("N/A"));
        assertEquals(State.NEUTRAL, PathPills.gradeState(null));
    }

    // ===================== PMTU =====================

    @Test
    void pmtuStateAndText() {
        assertEquals(State.GOOD, PathPills.pmtuState(Pmtu.CLEAN));
        assertEquals(State.AMBER, PathPills.pmtuState(Pmtu.REDUCED));
        assertEquals(State.BAD, PathPills.pmtuState(Pmtu.BLACK_HOLE));
        assertEquals(State.NEUTRAL, PathPills.pmtuState(Pmtu.UNKNOWN));
        assertEquals(State.NEUTRAL, PathPills.pmtuState(null));
        assertTrue(PathPills.pmtuText(Pmtu.BLACK_HOLE).toLowerCase().contains("agujero"));
    }

    @Test
    void pppoeHintFiresOnlyOnReducedV6Below() {
        Pmtu.PathMtu reduced = new Pmtu.PathMtu(1492, Pmtu.REDUCED, "1.1.1.1");
        // MTU v4 1500 / v6 1492 CON PMTU 1492 REDUCED = FIRMA PPPoE (CASO REAL DE ESTA MAQUINA)
        assertTrue(PathPills.pppoeHint(1500, 1492, reduced).contains("PPPoE"));
        // RUTA LIMPIA (NO REDUCED) NO ES PPPoE
        assertNull(PathPills.pppoeHint(1500, 1500, new Pmtu.PathMtu(1500, Pmtu.CLEAN, "1.1.1.1")));
        // AGUJERO NEGRO NO ES LA FIRMA PPPoE
        assertNull(PathPills.pppoeHint(1500, 1492, new Pmtu.PathMtu(1400, Pmtu.BLACK_HOLE, "1.1.1.1")));
        assertNull(PathPills.pppoeHint(1500, 1492, null));
    }

    // ===================== DOBLE PILA / EYEBALLS =====================

    @Test
    void dualStackStateMapsVerdicts() {
        assertEquals(State.GOOD, PathPills.dualStackState(DualStack.Verdict.DUAL_OK));
        assertEquals(State.BAD, PathPills.dualStackState(DualStack.Verdict.V6_BROKEN));
        assertEquals(State.NEUTRAL, PathPills.dualStackState(DualStack.Verdict.V4_ONLY));
        assertEquals(State.AMBER, PathPills.dualStackState(DualStack.Verdict.V6_ONLY));
        assertEquals(State.AMBER, PathPills.dualStackState(DualStack.Verdict.V4_BROKEN));
        assertEquals(State.NEUTRAL, PathPills.dualStackState(null));
    }

    @Test
    void eyeStateSurfacesTlsStall() {
        assertEquals(State.GOOD, PathPills.eyeState(Eyeballs.Verdict.V6_OK));
        assertEquals(State.AMBER, PathPills.eyeState(Eyeballs.Verdict.V6_SLOW));
        assertEquals(State.BAD, PathPills.eyeState(Eyeballs.Verdict.V6_TLS_STALL));
        assertEquals(State.BAD, PathPills.eyeState(Eyeballs.Verdict.V6_CONNECT_FAIL));
        assertEquals(State.NEUTRAL, PathPills.eyeState(Eyeballs.Verdict.NO_V6));
        assertTrue(PathPills.eyeText(Eyeballs.Verdict.V6_TLS_STALL).contains("atasca"));
    }

    @Test
    void legTextAndStateByLifecycle() {
        Eyeballs.Leg ok = new Eyeballs.Leg(true, "1.2.3.4", true, 20, true, 8, false);
        Eyeballs.Leg stall = new Eyeballs.Leg(true, "1.2.3.4", true, 20, false, -1, true);
        Eyeballs.Leg noConn = new Eyeballs.Leg(true, "1.2.3.4", false, -1, false, -1, false);
        Eyeballs.Leg unres = new Eyeballs.Leg(false, null, false, -1, false, -1, false);
        assertEquals(State.GOOD, PathPills.legState(ok));
        assertTrue(PathPills.legText(ok).contains("TLS ok"));
        assertEquals(State.BAD, PathPills.legState(stall));
        assertTrue(PathPills.legText(stall).contains("atasco"));
        assertEquals(State.BAD, PathPills.legState(noConn));
        assertEquals(State.NEUTRAL, PathPills.legState(unres));
        assertEquals("—", PathPills.legText(unres));
    }

    // ===================== NIC =====================

    @Test
    void driverYearParsesDateFormats() {
        assertEquals(2023, PathPills.driverYear("4-17-2023"));
        assertEquals(2019, PathPills.driverYear("2019"));
        assertEquals(2023, PathPills.driverYear("2023-04-17"));
        assertEquals(-1, PathPills.driverYear("3.1.8.0"));
        assertEquals(-1, PathPills.driverYear(""));
        assertEquals(-1, PathPills.driverYear(null));
    }

    @Test
    void driverOutdatedOnlyBeyondThreshold() {
        // 2019 EN 2026 = 7 AÑOS > 3 => DESACTUALIZADO (CASO REALTEK GbE); 2023 = 3 AÑOS => VIGENTE (MARVELL)
        assertTrue(PathPills.driverOutdated("4-17-2019", 2026, PathPills.MAX_DRIVER_AGE));
        assertFalse(PathPills.driverOutdated("4-17-2023", 2026, PathPills.MAX_DRIVER_AGE));
        assertFalse(PathPills.driverOutdated("", 2026, PathPills.MAX_DRIVER_AGE));
        assertEquals(State.AMBER, PathPills.driverState("4-17-2019", 2026));
        assertEquals(State.GOOD, PathPills.driverState("4-17-2023", 2026));
        assertEquals(State.NEUTRAL, PathPills.driverState("", 2026));
    }

    @Test
    void counterStateByRateThenTotal() {
        assertEquals(State.GOOD, PathPills.counterState(0, 0, 0, 0, 0, 0, 0, 0));
        assertEquals(State.BAD, PathPills.counterState(0, 2, 0, 0, 5, 9, 0, 0));
        assertEquals(State.AMBER, PathPills.counterState(0, 0, 0, 0, 3, 0, 0, 0));
    }

    @Test
    void mediaAndBusHelpers() {
        assertEquals(State.GOOD, PathPills.mediaState(1));
        assertEquals(State.BAD, PathPills.mediaState(2));
        assertEquals(State.NEUTRAL, PathPills.mediaState(0));
        assertTrue(PathPills.physicalBus("PCI"));
        assertTrue(PathPills.physicalBus("usb"));
        assertFalse(PathPills.physicalBus("ROOT"));
        assertFalse(PathPills.physicalBus(null));
    }

    // ===================== WIFI =====================

    @Test
    void congestionStateByOverlapCount() {
        assertEquals(State.GOOD, PathPills.congestionState(0));
        assertEquals(State.AMBER, PathPills.congestionState(1));
        assertEquals(State.AMBER, PathPills.congestionState(2));
        assertEquals(State.BAD, PathPills.congestionState(3));
    }

    // ===================== CGNAT =====================

    @Test
    void cgnatCriterionTextNamesEachRule() {
        assertTrue(PathPills.cgnatCriterionText(Topology.CgnatCriterion.SHARED_RANGE).contains("100.64"));
        assertTrue(PathPills.cgnatCriterionText(Topology.CgnatCriterion.PRIVATE_LAYERS).contains("NAT"));
        assertTrue(PathPills.cgnatCriterionText(Topology.CgnatCriterion.SAME_ASN).contains("(c)"));
    }

    // ===================== TUNEL / RUTA POR DEFECTO =====================

    @Test
    void tunnelInDefaultPathByCategoryOrRootBus() {
        // NIC FISICO: ETHERNET/WIFI SOBRE PCI/USB = SIN TUNEL
        assertFalse(PathPills.tunnelInDefaultPath(AdapterFacts.Category.ETHERNET, "PCI"));
        assertFalse(PathPills.tunnelInDefaultPath(AdapterFacts.Category.WIFI, "USB"));
        // CATEGORIA TUNNEL/OTHER (PPP, WinTun) = TUNEL
        assertTrue(PathPills.tunnelInDefaultPath(AdapterFacts.Category.TUNNEL, "PCI"));
        assertTrue(PathPills.tunnelInDefaultPath(AdapterFacts.Category.OTHER, "ROOT"));
        // ETHERNET SOBRE BUS ROOT (VSWITCH HYPER-V, TAP OPENVPN) = ADAPTADOR VIRTUAL
        assertTrue(PathPills.tunnelInDefaultPath(AdapterFacts.Category.ETHERNET, "ROOT"));
    }

    @Test
    void defaultPathNicPicksLowestMetricDefaultRoute() {
        AdapterFacts.Nic phys = nic(10, AdapterFacts.Category.ETHERNET);
        AdapterFacts.Nic virt = nic(20, AdapterFacts.Category.TUNNEL);
        // DOS RUTAS POR DEFECTO v4: LA VIRTUAL CON MENOR METRICA GANA (RUTA ACTIVA)
        List<Iphlp.Route> routes = List.of(
                new Iphlp.Route("0.0.0.0", 0, "10.0.0.1", 10, 100, false),
                new Iphlp.Route("0.0.0.0", 0, "0.0.0.0", 20, 5, false));
        AdapterFacts.Snapshot snap = new AdapterFacts.Snapshot(List.of(phys, virt), phys, routes);
        assertEquals(20, PathPills.defaultPathNic(snap).ifIndex());
    }

    @Test
    void measuredAtBlankWhenUnset() {
        assertEquals("", PathPills.measuredAt(0));
        assertTrue(PathPills.measuredAt(1_700_000_000_000L).startsWith("medido a las "));
    }

    private static AdapterFacts.Nic nic(int ifIndex, AdapterFacts.Category cat) {
        return new AdapterFacts.Nic("nic" + ifIndex, "nic" + ifIndex, "00:00:00:00:00:00", cat, true, 6,
                ifIndex, 0, 0, 1500, 1500, 0, 0, "", "",
                List.of(), List.of(), List.of(), List.of(), "", "");
    }
}
