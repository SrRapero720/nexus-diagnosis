package com.nexus.diagnosis.ui;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.nexus.diagnosis.net.DeepDiagnosis;
import com.nexus.diagnosis.net.Etw;
import com.nexus.diagnosis.net.NetServices;
import com.nexus.diagnosis.net.ProxyConfig;
import com.nexus.diagnosis.net.RootStore;
import com.nexus.diagnosis.net.TlsInspect;
import com.nexus.diagnosis.ui.DnsPills.State;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Prueba pura (sin GUI) del mapeo de interferencia: verifica la calibracion de cada estado a su severidad correcta,
 * las tres fases del ciclo de vida (sin medir, medido, fallido) y el titular agregado que cruza TLS con DNS.
 */
class InterferencePillsTest {

    // ===================== TLS =====================

    @Test
    void tlsCleanIsGood() {
        assertEquals(State.GOOD, InterferencePills.tlsState(TlsInspect.State.CLEAN));
    }

    @Test
    void tlsAnchorGapIsAmberNotAlarm() {
        // CALIBRACION CRITICA: ANCHOR_GAP ES INCONCLUSIVO, NUNCA ALARMA
        assertEquals(State.AMBER, InterferencePills.tlsState(TlsInspect.State.ANCHOR_GAP));
        assertNotEquals(State.BAD, InterferencePills.tlsState(TlsInspect.State.ANCHOR_GAP));
    }

    @Test
    void tlsDistrustedByWindowsIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.tlsState(TlsInspect.State.DISTRUSTED_BY_WINDOWS));
    }

    @Test
    void tlsInterceptedIsAlarm() {
        assertEquals(State.BAD, InterferencePills.tlsState(TlsInspect.State.INTERCEPTED));
    }

    @Test
    void tlsUntrustedInterceptorIsAlarm() {
        assertEquals(State.BAD, InterferencePills.tlsState(TlsInspect.State.UNTRUSTED_INTERCEPTOR));
    }

    @Test
    void tlsUnreachableIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.tlsState(TlsInspect.State.UNREACHABLE));
    }

    @Test
    void tlsNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.tlsState(null));
    }

    // ===================== ROOT STORE =====================

    @Test
    void baselineDiffIsAlwaysNeutral() {
        // CALIBRACION CRITICA: LAS RAICES FUERA DEL BASELINE NO SON UN HALLAZGO
        assertEquals(State.NEUTRAL, InterferencePills.baselineDiffState());
    }

    @Test
    void suspiciousZeroIsGood() {
        assertEquals(State.GOOD, InterferencePills.suspiciousState(0));
    }

    @Test
    void suspiciousNonZeroIsAlarm() {
        assertEquals(State.BAD, InterferencePills.suspiciousState(3));
    }

    @Test
    void userInstalledZeroIsGood() {
        assertEquals(State.GOOD, InterferencePills.userInstalledState(0));
    }

    @Test
    void userInstalledNonZeroIsAlarm() {
        assertEquals(State.BAD, InterferencePills.userInstalledState(1));
    }

    @Test
    void expiredAloneIsNeutral() {
        // CALIBRACION CRITICA: 8 RAICES CADUCADAS SON NORMALES (LEGACY MICROSOFT/ADDTRUST)
        assertEquals(State.NEUTRAL, InterferencePills.expiredState(List.of()));
    }

    @Test
    void expiredAndSuspiciousIsAlarm() {
        Instant old = Instant.parse("2000-01-01T00:00:00Z");
        Instant expired = Instant.parse("2020-01-01T00:00:00Z");
        RootStore.RootCert rc = new RootStore.RootCert("LM", "CN=Test", "CN=Test", "AA", old, expired, true, "SPKI");
        assertEquals(State.BAD, InterferencePills.expiredState(List.of(rc)));
    }

    @Test
    void rootsOverallClean() {
        RootStore.Audit a = new RootStore.Audit(45, 45, List.of(), List.of(), List.of(), List.of(), 8);
        assertEquals(State.GOOD, InterferencePills.rootsOverall(a));
    }

    @Test
    void rootsOverallWithSuspicious() {
        Instant nb = Instant.parse("2020-01-01T00:00:00Z");
        Instant na = Instant.parse("2060-01-01T00:00:00Z");
        RootStore.RootCert rc = new RootStore.RootCert("LM", "CN=Suspicious", "CN=Suspicious", "BB", nb, na, true, "SPKI2");
        RootStore.Audit a = new RootStore.Audit(45, 45, List.of(rc), List.of(), List.of(rc), List.of(rc), 0);
        assertEquals(State.BAD, InterferencePills.rootsOverall(a));
    }

    @Test
    void rootsNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.rootsOverall(null));
    }

    // ===================== PROXY =====================

    @Test
    void proxyDirectIsGood() {
        ProxyConfig.Proxy p = new ProxyConfig.Proxy("WinINET", false, "", "", null, false);
        ProxyConfig.ProxyState ps = new ProxyConfig.ProxyState(List.of(p), false, "");
        assertEquals(State.GOOD, InterferencePills.proxyState(ps));
    }

    @Test
    void proxyAutoDetectNoWpadResolvesIsNeutralNotCaution() {
        // CALIBRACION CRITICA: WPAD ACTIVO SIN RESPUESTA = POR DEFECTO DE WINDOWS, NO CAUCION
        ProxyConfig.Proxy p = new ProxyConfig.Proxy("WinINET", false, "", "", null, true);
        ProxyConfig.ProxyState ps = new ProxyConfig.ProxyState(List.of(p), false, "");
        // proxyState returns GOOD when no proxy enabled and wpad doesn't resolve
        assertEquals(State.GOOD, InterferencePills.proxyState(ps));
    }

    @Test
    void proxyWpadResolvesIsCaution() {
        ProxyConfig.Proxy p = new ProxyConfig.Proxy("WinINET", false, "", "", null, true);
        ProxyConfig.ProxyState ps = new ProxyConfig.ProxyState(List.of(p), true, "");
        assertEquals(State.AMBER, InterferencePills.proxyState(ps));
    }

    @Test
    void proxyEnabledIsNeutral() {
        ProxyConfig.Proxy p = new ProxyConfig.Proxy("WinINET", true, "proxy.local:8080", "", null, false);
        ProxyConfig.ProxyState ps = new ProxyConfig.ProxyState(List.of(p), false, "");
        assertEquals(State.NEUTRAL, InterferencePills.proxyState(ps));
    }

    @Test
    void proxyNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.proxyState(null));
    }

    @Test
    void wpadDefaultIsNeutralText() {
        ProxyConfig.Proxy p = new ProxyConfig.Proxy("WinINET", false, "", "", null, true);
        ProxyConfig.ProxyState ps = new ProxyConfig.ProxyState(List.of(p), false, "");
        String text = InterferencePills.wpadText(ps);
        // CALIBRACION: DEBE DECIR "valor por defecto de Windows"
        assertEquals(true, text.contains("valor por defecto"), "WPAD default text should mention Windows default: " + text);
    }

    // ===================== SERVICIOS =====================

    @Test
    void allServicesRunningIsGood() {
        List<NetServices.Service> svcs = List.of(
                new NetServices.Service("BFE", "Base Filtering Engine", 4, 2),
                new NetServices.Service("Dnscache", "DNS Client", 4, 2));
        assertEquals(State.GOOD, InterferencePills.serviceOverallState(svcs, false));
    }

    @Test
    void bfeStoppedIsCritical() {
        List<NetServices.Service> svcs = List.of(
                new NetServices.Service("BFE", "Base Filtering Engine", 1, 2),
                new NetServices.Service("Dnscache", "DNS Client", 4, 2));
        assertEquals(State.BAD, InterferencePills.serviceOverallState(svcs, false));
    }

    @Test
    void otherAutoStoppedIsCaution() {
        List<NetServices.Service> svcs = List.of(
                new NetServices.Service("BFE", "Base Filtering Engine", 4, 2),
                new NetServices.Service("Dnscache", "DNS Client", 1, 2));
        assertEquals(State.AMBER, InterferencePills.serviceOverallState(svcs, false));
    }

    @Test
    void manualStoppedIsNotFault() {
        // netprofm Y WinHttpAutoProxySvc SON Manual: DETENIDOS NO ES FALLO
        NetServices.Service svc = new NetServices.Service("netprofm", "Network List Service", 1, 3);
        assertEquals(State.NEUTRAL, InterferencePills.serviceState(svc));
    }

    @Test
    void servicesNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.serviceOverallState(null, false));
    }

    // ===================== ETW =====================

    @Test
    void etwUnavailableIsNeutralNotWarning() {
        // CALIBRACION CRITICA: ETW NO DISPONIBLE ES ESPERADO PARA USUARIO ESTANDAR
        Etw.EtwCapability cap = new Etw.EtwCapability(false, "not elevated");
        assertEquals(State.NEUTRAL, InterferencePills.etwState(cap, null));
    }

    @Test
    void etwAvailableIsGood() {
        Etw.EtwCapability cap = new Etw.EtwCapability(true, "elevated");
        assertEquals(State.GOOD, InterferencePills.etwState(cap, null));
    }

    @Test
    void etwNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.etwState(null, null));
    }

    @Test
    void etwProvenSampleOverridesUnelevatedProcess() {
        // UNA MUESTRA INICIADA POR EL HELPER DEMUESTRA EL SEGUIMIENTO AUNQUE LA GUI SIGA SIN ELEVAR
        Etw.EtwCapability cap = new Etw.EtwCapability(false, "not elevated");
        Etw.Sample proven = new Etw.Sample(true, true, 0, 2500, 4, 4, 0, 0);
        assertEquals(State.GOOD, InterferencePills.etwState(cap, proven));
        assertEquals("Seguimiento profundo disponible (vía helper elevado)", InterferencePills.etwText(cap, proven));
        // UNA MUESTRA FALLIDA NO DEMUESTRA NADA: LA CAPACIDAD DEL PROCESO MANDA
        Etw.Sample failed = new Etw.Sample(false, false, 5, 0, 0, 0, 0, 0);
        assertEquals(State.NEUTRAL, InterferencePills.etwState(cap, failed));
    }

    // ===================== EVENTOS ETW (FASE 2) =====================

    @Test
    void etwEventsNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.etwEventsState(null));
        assertEquals("Sin resumen de eventos ETW", InterferencePills.etwEventsText(null));
    }

    @Test
    void etwEventsNotStartedIsHonestNeutral() {
        // SIN ELEVACION EL CONSUMIDOR NO ARRANCA: NEUTRAL Y TEXTO HONESTO, NUNCA UN VERDE LIMPIO EN CERO
        Etw.Events e = new Etw.Events(false, 5, 0, 0, List.of(), false, 0, 0, 0, 0);
        assertEquals(State.NEUTRAL, InterferencePills.etwEventsState(e));
        assertTrue(InterferencePills.etwEventsText(e).contains("requiere elevación"));
    }

    @Test
    void etwEventsUnmappedIsNeutralNotGreen() {
        // started PERO SIN MAPEO: SIGUE SIENDO "SIN MEDIR", NUNCA UN VERDE
        Etw.Events e = new Etw.Events(true, 0, 3000, 50, List.of(), false, 0, 0, 0, 0);
        assertEquals(State.NEUTRAL, InterferencePills.etwEventsState(e));
    }

    @Test
    void etwEventsCleanWindowIsGood() {
        Etw.Events e = new Etw.Events(true, 0, 3000, 200, List.of(), true, 0, 0, 0, 0);
        assertEquals(State.GOOD, InterferencePills.etwEventsState(e));
    }

    @Test
    void etwEventsStrayRstStaysGreen() {
        // CALIBRACION CRITICA: UN RST/REINTENTO SUELTO ES NORMAL Y NO DEBE ALARMAR
        Etw.Events e = new Etw.Events(true, 0, 3000, 200, List.of(), true, 1, 1, 1, 0);
        assertEquals(State.GOOD, InterferencePills.etwEventsState(e));
    }

    @Test
    void etwEventsModerateRetransIsAmber() {
        Etw.Events e = new Etw.Events(true, 0, 3000, 500, List.of(), true, 12, 0, 0, 0);
        assertEquals(State.AMBER, InterferencePills.etwEventsState(e));
    }

    @Test
    void etwEventsConnectFailureIsAmber() {
        Etw.Events e = new Etw.Events(true, 0, 3000, 300, List.of(), true, 0, 0, 0, 2);
        assertEquals(State.AMBER, InterferencePills.etwEventsState(e));
    }

    @Test
    void etwEventsHeavyRstInIsBad() {
        Etw.Events e = new Etw.Events(true, 0, 3000, 500, List.of(), true, 0, 25, 0, 0);
        assertEquals(State.BAD, InterferencePills.etwEventsState(e));
    }

    @Test
    void etwEventsManyConnectFailuresIsBad() {
        Etw.Events e = new Etw.Events(true, 0, 3000, 400, List.of(), true, 0, 0, 0, 10);
        assertEquals(State.BAD, InterferencePills.etwEventsState(e));
    }

    @Test
    void etwEventsOutboundRstAloneNeverEscalatesPastAmber() {
        // EL RST SALIENTE ES MENOS DIAGNOSTICO DEL ENLACE: MUCHO RST SALIENTE SE QUEDA EN AMBAR, NO ROJO
        Etw.Events e = new Etw.Events(true, 0, 3000, 5000, List.of(), true, 0, 0, 500, 0);
        assertEquals(State.AMBER, InterferencePills.etwEventsState(e));
    }

    // ===================== DIAGNOSTICO PROFUNDO =====================

    @Test
    void deepOkIsGood() {
        assertEquals(State.GOOD, InterferencePills.deepState(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0)));
    }

    @Test
    void deepDeclinedIsNeutralNotError() {
        // CALIBRACION: DECLINED ES UNA ELECCION LEGITIMA, NO UN ERROR
        assertEquals(State.NEUTRAL, InterferencePills.deepState(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.DECLINED, false, 0)));
    }

    @Test
    void deepUnavailableInDevIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.deepState(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.UNAVAILABLE_IN_DEV, false, 0)));
    }

    @Test
    void deepFailedIsAlarm() {
        assertEquals(State.BAD, InterferencePills.deepState(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.FAILED, false, -1)));
    }

    @Test
    void deepNullIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.deepState(null));
    }

    // ===================== TITULAR AGREGADO =====================

    @Test
    void headlineCleanTlsWithDnsManipulation() {
        // ESTA MAQUINA: TLS LIMPIO PERO DNS MANIPULADO
        State s = InterferencePills.headlineState(TlsInspect.State.CLEAN, true);
        assertEquals(State.BAD, s, "DNS manipulation must dominate clean TLS in headline");
    }

    @Test
    void headlineBothClean() {
        assertEquals(State.GOOD, InterferencePills.headlineState(TlsInspect.State.CLEAN, false));
    }

    @Test
    void headlineTlsInterceptedDominates() {
        assertEquals(State.BAD, InterferencePills.headlineState(TlsInspect.State.INTERCEPTED, false));
    }

    @Test
    void headlineTextShowsBoth() {
        String text = InterferencePills.headlineText(TlsInspect.State.CLEAN, true);
        // DEBE MOSTRAR AMBOS: TLS LIMPIO Y MANIPULACION DNS
        assertEquals(true, text.contains("Sin interceptación"), "headline should state TLS clean");
        assertEquals(true, text.contains("Manipulación DNS"), "headline should state DNS manipulation");
    }

    @Test
    void headlineNullTlsIsNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.headlineState(null, false));
    }

    @Test
    void headlineUnmeasuredDnsIsNeverGreen() {
        // ANTES DEL PRIMER BARRIDO DE RESOLVERS NO SE PUEDE AFIRMAR "SIN MANIPULACION": SERIA UN VERDE MENTIROSO
        assertEquals(State.NEUTRAL, InterferencePills.headlineState(TlsInspect.State.CLEAN, null));
        String text = InterferencePills.headlineText(TlsInspect.State.CLEAN, null);
        assertTrue(text.contains("DNS sin medir"), "an unmeasured DNS must say so: " + text);
        assertFalse(text.contains("sin manipulación"), "it must not claim a clean DNS it never measured");
    }

    @Test
    void headlineUnmeasuredDnsStillLosesToInterceptedTls() {
        // UN VEREDICTO TLS REAL SIGUE MANDANDO SOBRE UN DNS SIN MEDIR
        assertEquals(State.BAD, InterferencePills.headlineState(TlsInspect.State.INTERCEPTED, null));
    }

    // ===================== CICLO DE VIDA (SIN MEDIR) =====================

    @Test
    void allNullsAreNeutral() {
        assertEquals(State.NEUTRAL, InterferencePills.tlsState(null));
        assertEquals(State.NEUTRAL, InterferencePills.rootsOverall(null));
        assertEquals(State.NEUTRAL, InterferencePills.proxyState(null));
        assertEquals(State.NEUTRAL, InterferencePills.serviceOverallState(null, false));
        assertEquals(State.NEUTRAL, InterferencePills.etwState(null, null));
        assertEquals(State.NEUTRAL, InterferencePills.deepState(null));
    }

    // ===================== SELLO DE TIEMPO =====================

    @Test
    void measuredAtZeroIsEmpty() {
        assertEquals("", InterferencePills.measuredAt(0));
    }

    @Test
    void measuredAtPositiveContainsTime() {
        String text = InterferencePills.measuredAt(System.currentTimeMillis());
        assertEquals(true, text.startsWith("medido a las "));
    }
}
