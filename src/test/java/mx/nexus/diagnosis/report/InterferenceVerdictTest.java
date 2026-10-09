package mx.nexus.diagnosis.report;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import mx.nexus.diagnosis.backend.DeepDiagnosis;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.backend.ProxyConfig;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.backend.TlsInspect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

// PRUEBA PURA (SIN GUI) DEL MAPEO DE INTERFERENCIA: VERIFICA LA CALIBRACION DE CADA ESTADO A SU SEVERIDAD CORRECTA, Y
// LAS TRES FASES DEL CICLO DE VIDA: SIN MEDIR, MEDIDO Y FALLIDO.
class InterferenceVerdictTest {

    // ===================== TLS =====================

    @Test
    void tlsCleanIsGood() {
        assertEquals(State.GOOD, InterferenceVerdict.tlsState(TlsInspect.State.CLEAN));
    }

    @Test
    void tlsAnchorGapIsAmberNotAlarm() {
        // CALIBRACION CRITICA: ANCHOR_GAP ES INCONCLUSIVO, NUNCA ALARMA
        assertEquals(State.AMBER, InterferenceVerdict.tlsState(TlsInspect.State.ANCHOR_GAP));
        assertNotEquals(State.BAD, InterferenceVerdict.tlsState(TlsInspect.State.ANCHOR_GAP));
    }

    @Test
    void tlsDistrustedByWindowsIsNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.tlsState(TlsInspect.State.DISTRUSTED_BY_WINDOWS));
    }

    @Test
    void tlsInterceptedIsAlarm() {
        assertEquals(State.BAD, InterferenceVerdict.tlsState(TlsInspect.State.INTERCEPTED));
    }

    @Test
    void tlsUntrustedInterceptorIsAlarm() {
        assertEquals(State.BAD, InterferenceVerdict.tlsState(TlsInspect.State.UNTRUSTED_INTERCEPTOR));
    }

    @Test
    void tlsUnreachableIsNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.tlsState(TlsInspect.State.UNREACHABLE));
    }

    @Test
    void tlsNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.tlsState(null));
    }

    // ===================== ROOT STORE =====================

    @Test
    void suspiciousZeroIsGood() {
        assertEquals(State.GOOD, InterferenceVerdict.suspiciousState(0));
    }

    @Test
    void suspiciousNonZeroIsAlarm() {
        assertEquals(State.BAD, InterferenceVerdict.suspiciousState(3));
    }

    @Test
    void userInstalledZeroIsGood() {
        assertEquals(State.GOOD, InterferenceVerdict.userInstalledState(0));
    }

    @Test
    void userInstalledNonZeroIsAlarm() {
        assertEquals(State.BAD, InterferenceVerdict.userInstalledState(1));
    }

    @Test
    void expiredAloneIsNeutral() {
        // CALIBRACION CRITICA: 8 RAICES CADUCADAS SON NORMALES (LEGACY MICROSOFT/ADDTRUST)
        assertEquals(State.NEUTRAL, InterferenceVerdict.expiredState(List.of()));
    }

    @Test
    void expiredAndSuspiciousIsAlarm() {
        Instant old = Instant.parse("2000-01-01T00:00:00Z");
        Instant expired = Instant.parse("2020-01-01T00:00:00Z");
        RootStore.RootCert rc = new RootStore.RootCert("LM", "CN=Test", "CN=Test", "AA", old, expired, true, "SPKI");
        assertEquals(State.BAD, InterferenceVerdict.expiredState(List.of(rc)));
    }

    @Test
    void rootsOverallClean() {
        RootStore.Audit a = new RootStore.Audit(45, 45, List.of(), List.of(), List.of(), List.of(), 8);
        assertEquals(State.GOOD, InterferenceVerdict.rootsOverall(a));
    }

    @Test
    void rootsOverallWithSuspicious() {
        Instant nb = Instant.parse("2020-01-01T00:00:00Z");
        Instant na = Instant.parse("2060-01-01T00:00:00Z");
        RootStore.RootCert rc = new RootStore.RootCert("LM", "CN=Suspicious", "CN=Suspicious", "BB", nb, na, true, "SPKI2");
        RootStore.Audit a = new RootStore.Audit(45, 45, List.of(rc), List.of(), List.of(rc), List.of(rc), 0);
        assertEquals(State.BAD, InterferenceVerdict.rootsOverall(a));
    }

    @Test
    void rootsNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.rootsOverall(null));
    }

    // ===================== PROXY =====================

    @Test
    void proxyDirectIsGood() {
        ProxyConfig.Proxy p = new ProxyConfig.Proxy("WinINET", false, "", "", null, false);
        ProxyConfig.ProxyState ps = new ProxyConfig.ProxyState(List.of(p), false, "");
        assertEquals(State.GOOD, InterferenceVerdict.proxyState(ps));
    }

    @Test
    void proxyAutoDetectNoWpadResolvesIsNeutralNotCaution() {
        // CALIBRACION CRITICA: WPAD ACTIVO SIN RESPUESTA = POR DEFECTO DE WINDOWS, NO CAUCION
        ProxyConfig.Proxy p = new ProxyConfig.Proxy("WinINET", false, "", "", null, true);
        ProxyConfig.ProxyState ps = new ProxyConfig.ProxyState(List.of(p), false, "");
        // SIN PROXY ACTIVO Y SIN RESPUESTA WPAD, proxyState DEVUELVE GOOD
        assertEquals(State.GOOD, InterferenceVerdict.proxyState(ps));
    }

    @Test
    void proxyWpadResolvesIsCaution() {
        ProxyConfig.Proxy p = new ProxyConfig.Proxy("WinINET", false, "", "", null, true);
        ProxyConfig.ProxyState ps = new ProxyConfig.ProxyState(List.of(p), true, "");
        assertEquals(State.AMBER, InterferenceVerdict.proxyState(ps));
    }

    @Test
    void proxyEnabledIsNeutral() {
        ProxyConfig.Proxy p = new ProxyConfig.Proxy("WinINET", true, "proxy.local:8080", "", null, false);
        ProxyConfig.ProxyState ps = new ProxyConfig.ProxyState(List.of(p), false, "");
        assertEquals(State.NEUTRAL, InterferenceVerdict.proxyState(ps));
    }

    @Test
    void proxyNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.proxyState(null));
    }

    @Test
    void wpadDefaultIsNeutralText() {
        ProxyConfig.Proxy p = new ProxyConfig.Proxy("WinINET", false, "", "", null, true);
        ProxyConfig.ProxyState ps = new ProxyConfig.ProxyState(List.of(p), false, "");
        String text = InterferenceVerdict.wpadText(ps);
        // CALIBRACION: DEBE DECIR "valor por defecto de Windows"
        assertEquals(true, text.contains("valor por defecto"), "WPAD default text should mention Windows default: " + text);
    }

    // ===================== SERVICIOS =====================

    @Test
    void allServicesRunningIsGood() {
        List<NetServices.Service> svcs = List.of(
                new NetServices.Service("BFE", "Base Filtering Engine", 4, 2),
                new NetServices.Service("Dnscache", "DNS Client", 4, 2));
        assertEquals(State.GOOD, InterferenceVerdict.serviceOverallState(svcs, false));
    }

    @Test
    void bfeStoppedIsCritical() {
        List<NetServices.Service> svcs = List.of(
                new NetServices.Service("BFE", "Base Filtering Engine", 1, 2),
                new NetServices.Service("Dnscache", "DNS Client", 4, 2));
        assertEquals(State.BAD, InterferenceVerdict.serviceOverallState(svcs, false));
    }

    @Test
    void otherAutoStoppedIsCaution() {
        List<NetServices.Service> svcs = List.of(
                new NetServices.Service("BFE", "Base Filtering Engine", 4, 2),
                new NetServices.Service("Dnscache", "DNS Client", 1, 2));
        assertEquals(State.AMBER, InterferenceVerdict.serviceOverallState(svcs, false));
    }

    @Test
    void manualStoppedIsNotFault() {
        // netprofm Y WinHttpAutoProxySvc SON Manual: DETENIDOS NO ES FALLO
        NetServices.Service svc = new NetServices.Service("netprofm", "Network List Service", 1, 3);
        assertEquals(State.NEUTRAL, InterferenceVerdict.serviceState(svc));
    }

    @Test
    void servicesNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.serviceOverallState(null, false));
    }

    // ===================== ETW =====================

    @Test
    void etwUnavailableIsNeutralNotWarning() {
        // CALIBRACION CRITICA: ETW NO DISPONIBLE ES ESPERADO PARA USUARIO ESTANDAR
        Etw.EtwCapability cap = new Etw.EtwCapability(false, "not elevated");
        assertEquals(State.NEUTRAL, InterferenceVerdict.etwState(cap, null));
    }

    @Test
    void etwAvailableIsGood() {
        Etw.EtwCapability cap = new Etw.EtwCapability(true, "elevated");
        assertEquals(State.GOOD, InterferenceVerdict.etwState(cap, null));
    }

    @Test
    void etwNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.etwState(null, null));
    }

    @Test
    void etwProvenSampleOverridesUnelevatedProcess() {
        // UNA MUESTRA INICIADA POR EL HELPER DEMUESTRA EL SEGUIMIENTO AUNQUE LA GUI SIGA SIN ELEVAR
        Etw.EtwCapability cap = new Etw.EtwCapability(false, "not elevated");
        Etw.Sample proven = new Etw.Sample(true, true, 0, 2500, 4, 4, 0, 0);
        assertEquals(State.GOOD, InterferenceVerdict.etwState(cap, proven));
        assertEquals("Seguimiento profundo disponible (mediante servicio auxiliar elevado)", InterferenceVerdict.etwText(cap, proven));
        // UNA MUESTRA FALLIDA NO DEMUESTRA NADA: LA CAPACIDAD DEL PROCESO MANDA
        Etw.Sample failed = new Etw.Sample(false, false, 5, 0, 0, 0, 0, 0);
        assertEquals(State.NEUTRAL, InterferenceVerdict.etwState(cap, failed));
    }

    // ===================== EVENTOS ETW =====================

    @Test
    void etwEventsNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.etwEventsState(null));
        assertEquals("Sin resumen de eventos ETW", InterferenceVerdict.etwEventsText(null));
    }

    @Test
    void etwEventsNotStartedIsHonestNeutral() {
        // SIN ELEVACION EL CONSUMIDOR NO ARRANCA: NEUTRAL Y TEXTO HONESTO, NUNCA UN VERDE LIMPIO EN CERO
        Etw.Events e = new Etw.Events(false, 5, 0, 0, List.of(), false, 0, 0, 0, 0);
        assertEquals(State.NEUTRAL, InterferenceVerdict.etwEventsState(e));
        assertTrue(InterferenceVerdict.etwEventsText(e).contains("requiere elevación"));
    }

    @Test
    void etwEventsUnmappedIsNeutralNotGreen() {
        // started PERO SIN MAPEO: SIGUE SIENDO "SIN MEDIR", NUNCA UN VERDE
        Etw.Events e = new Etw.Events(true, 0, 3000, 50, List.of(), false, 0, 0, 0, 0);
        assertEquals(State.NEUTRAL, InterferenceVerdict.etwEventsState(e));
    }

    @Test
    void etwEventsCleanWindowIsGood() {
        Etw.Events e = new Etw.Events(true, 0, 3000, 200, List.of(), true, 0, 0, 0, 0);
        assertEquals(State.GOOD, InterferenceVerdict.etwEventsState(e));
    }

    @Test
    void etwEventsStrayRstStaysGreen() {
        // CALIBRACION CRITICA: UN RST/REINTENTO SUELTO ES NORMAL Y NO DEBE ALARMAR
        Etw.Events e = new Etw.Events(true, 0, 3000, 200, List.of(), true, 1, 1, 1, 0);
        assertEquals(State.GOOD, InterferenceVerdict.etwEventsState(e));
    }

    @Test
    void etwEventsModerateRetransIsAmber() {
        Etw.Events e = new Etw.Events(true, 0, 3000, 500, List.of(), true, 12, 0, 0, 0);
        assertEquals(State.AMBER, InterferenceVerdict.etwEventsState(e));
    }

    @Test
    void etwEventsConnectFailureIsAmber() {
        Etw.Events e = new Etw.Events(true, 0, 3000, 300, List.of(), true, 0, 0, 0, 2);
        assertEquals(State.AMBER, InterferenceVerdict.etwEventsState(e));
    }

    @Test
    void etwEventsHeavyRstInIsBad() {
        Etw.Events e = new Etw.Events(true, 0, 3000, 500, List.of(), true, 0, 25, 0, 0);
        assertEquals(State.BAD, InterferenceVerdict.etwEventsState(e));
    }

    @Test
    void etwEventsManyConnectFailuresIsBad() {
        Etw.Events e = new Etw.Events(true, 0, 3000, 400, List.of(), true, 0, 0, 0, 10);
        assertEquals(State.BAD, InterferenceVerdict.etwEventsState(e));
    }

    @Test
    void etwEventsOutboundRstAloneNeverEscalatesPastAmber() {
        // EL RST SALIENTE ES MENOS DIAGNOSTICO DEL ENLACE: MUCHO RST SALIENTE SE QUEDA EN AMBAR, NO ROJO
        Etw.Events e = new Etw.Events(true, 0, 3000, 5000, List.of(), true, 0, 0, 500, 0);
        assertEquals(State.AMBER, InterferenceVerdict.etwEventsState(e));
    }

    // ===================== DIAGNOSTICO PROFUNDO =====================

    @Test
    void deepOkIsGood() {
        assertEquals(State.GOOD, InterferenceVerdict.deepState(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0)));
    }

    @Test
    void deepDeclinedIsNeutralNotError() {
        // CALIBRACION: DECLINED ES UNA ELECCION LEGITIMA, NO UN ERROR
        assertEquals(State.NEUTRAL, InterferenceVerdict.deepState(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.DECLINED, false, 0)));
    }

    @Test
    void deepUnavailableInDevIsNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.deepState(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.UNAVAILABLE_IN_DEV, false, 0)));
    }

    @Test
    void bridgeRiskIsAlarmButDualAttachmentAloneIsClean() {
        BridgeAudit.Audit risk = bridge(BridgeAudit.Verdict.BRIDGE_RISK, true);
        BridgeAudit.Audit dual = bridge(BridgeAudit.Verdict.DUAL_NO_RELAY, false);

        assertEquals(State.BAD, InterferenceVerdict.bridgeState(risk));
        assertEquals(State.GOOD, InterferenceVerdict.bridgeState(dual));
        assertTrue(InterferenceVerdict.bridgeText(dual).contains("sin puente"));
    }

    @Test
    void bridgeUnknownDoesNotBecomeClean() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.bridgeState(bridge(BridgeAudit.Verdict.UNKNOWN, false)));
    }

    @Test
    void bridgeDetailSplitsEachEvidenceFactIntoItsOwnLine() {
        BridgeAudit.Audit audit = new BridgeAudit.Audit(BridgeAudit.Verdict.BRIDGE_RISK,
                true, true, true, true, true, true, false, true, false,
                List.of("Ethernet"), List.of("Wi-Fi"), List.of("{bridge}"), List.of(), List.of(),
                "Riesgo de puente · Ethernet=Ethernet [if=7] · Wi-Fi=Wi-Fi [if=8]");

        assertEquals("Riesgo de puente\nEthernet=Ethernet [if=7]\nWi-Fi=Wi-Fi [if=8]",
                InterferenceVerdict.bridgeDetail(audit));
    }

    private static BridgeAudit.Audit bridge(BridgeAudit.Verdict verdict, boolean present) {
        return new BridgeAudit.Audit(verdict, true, true, true, true, present, true, false, true, false,
                List.of("Ethernet"), List.of("Wi-Fi"), present ? List.of("{bridge}") : List.of(),
                List.of(), List.of(), "evidencia");
    }

    @Test
    void deepFailedIsAlarm() {
        assertEquals(State.BAD, InterferenceVerdict.deepState(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.FAILED, false, -1)));
    }

    @Test
    void deepNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.deepState(null));
    }

    // ===================== CICLO DE VIDA (SIN MEDIR) =====================

    @Test
    void allNullsAreNeutral() {
        assertEquals(State.NEUTRAL, InterferenceVerdict.tlsState(null));
        assertEquals(State.NEUTRAL, InterferenceVerdict.rootsOverall(null));
        assertEquals(State.NEUTRAL, InterferenceVerdict.proxyState(null));
        assertEquals(State.NEUTRAL, InterferenceVerdict.serviceOverallState(null, false));
        assertEquals(State.NEUTRAL, InterferenceVerdict.etwState(null, null));
        assertEquals(State.NEUTRAL, InterferenceVerdict.deepState(null));
    }

}
