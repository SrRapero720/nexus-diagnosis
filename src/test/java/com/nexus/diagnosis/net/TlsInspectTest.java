package com.nexus.diagnosis.net;

import java.time.Instant;
import java.util.List;

import com.nexus.diagnosis.data.TlsChain;
import com.nexus.diagnosis.data.TlsEvidence;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import com.nexus.diagnosis.win.RootStore;

/**
 * Pruebas del clasificador de interceptacion TLS: la logica de veredicto se prueba pura con cadenas y
 * auditorias sinteticas (sin red ni certificados), cubriendo cada rama y la precedencia del veredicto global.
 * Ademas una corrida en vivo contra las anclas publicas comprueba que la pasada cacerts valida y se recupera
 * un ancla publica; se salta con mensaje si no hay red.
 */
class TlsInspectTest {

    private static final RootStore.Audit EMPTY = new RootStore.Audit(45, 45, List.of(), List.of(), List.of(), List.of(), 0);

    @Test
    void cleanWhenBothStoresValidate() {
        TlsChain c = TlsInspect.classify(ev(true, true, false, true, true, true, "CN=DigiCert", "", "SPKI-PUB", old(), false), EMPTY);
        assertEquals(TlsInspect.State.CLEAN, c.state());
    }

    @Test
    void distrustedByWindowsWhenCacertsOkWindowsFail() {
        TlsChain c = TlsInspect.classify(ev(true, true, false, true, true, false, "CN=DigiCert", "", "SPKI-PUB", old(), false), EMPTY);
        assertEquals(TlsInspect.State.DISTRUSTED_BY_WINDOWS, c.state());
    }

    @Test
    void anchorGapWhenWindowsOkAndAnchorMatchesCacertsBySpki() {
        // 4a: EL ANCLA RECUPERADA COINCIDE CON UNA CA DE cacerts -> DESFASE DE GENERACION, NUNCA INTERCEPTED
        TlsChain c = TlsInspect.classify(ev(true, true, false, true, false, true, "CN=USERTrust RSA", "", "SPKI-PUB", old(), true), EMPTY);
        assertEquals(TlsInspect.State.ANCHOR_GAP, c.state());
    }

    @Test
    void interceptedWhenAnchorMatchesVendorList() {
        // 4b: ANCLA NO PUBLICA CON NOMBRE DE FABRICANTE DE INSPECCION TLS
        TlsChain c = TlsInspect.classify(ev(true, true, false, true, false, true, "CN=FortiGate CA, O=Fortinet Ltd", "Fortinet Ltd", "SPKI-EVIL", old(), false), EMPTY);
        assertEquals(TlsInspect.State.INTERCEPTED, c.state());
        assertTrue(c.detail().contains("nombre de fabricante"), c.detail());
    }

    @Test
    void interceptedWhenAnchorIsUserInstalled() {
        // 4b: ANCLA NO PUBLICA, SIN NOMBRE DE FABRICANTE, PERO LISTADA COMO INSTALADA POR EL USUARIO EN LA AUDITORIA
        RootStore.RootCert ui = new RootStore.RootCert("CurrentUser", "CN=Corp Proxy", "CN=Corp Proxy", "THUMB",
                old(), future(), true, "SPKI-USER");
        RootStore.Audit audit = new RootStore.Audit(45, 46, List.of(ui), List.of(ui), List.of(ui), List.of(ui), 0);
        TlsChain c = TlsInspect.classify(ev(true, true, false, true, false, true, "CN=Corp Proxy", "", "SPKI-USER", old(), false), audit);
        assertEquals(TlsInspect.State.INTERCEPTED, c.state());
        assertTrue(c.detail().contains("instalada por el usuario"), c.detail());
    }

    @Test
    void interceptedWhenAnchorNotBeforeIsRecent() {
        // 4b: ANCLA NO PUBLICA, SIN FABRICANTE NI ORIGEN DE USUARIO, PERO CON NotBefore RECIENTE
        TlsChain c = TlsInspect.classify(ev(true, true, false, true, false, true, "CN=Some Local Root", "", "SPKI-NEW", Instant.now().minusSeconds(3600), false), EMPTY);
        assertEquals(TlsInspect.State.INTERCEPTED, c.state());
        assertTrue(c.detail().contains("reciente"), c.detail());
    }

    @Test
    void anchorGapInconclusiveWhenNoPublicMatchAndNoSignal() {
        // 4c: ANCLA SOLO EN WINDOWS, VIEJA, SIN FABRICANTE NI ORIGEN DE USUARIO -> INCONCLUSA, NO ALARMA
        TlsChain c = TlsInspect.classify(ev(true, true, false, true, false, true, "CN=Legacy OEM Root", "", "SPKI-OLD", old(), false), EMPTY);
        assertEquals(TlsInspect.State.ANCHOR_GAP, c.state());
        assertTrue(c.detail().contains("inconcluso"), c.detail());
    }

    @Test
    void untrustedInterceptorWhenBothValidationsFail() {
        // 5: CAPTURA OK PERO cacerts Y WINDOWS RECHAZAN -> INTERCEPTOR NO CONFIABLE / MITM
        TlsChain c = TlsInspect.classify(ev(true, true, false, true, false, false, "", "", "", null, false), EMPTY);
        assertEquals(TlsInspect.State.UNTRUSTED_INTERCEPTOR, c.state());
    }

    @Test
    void unreachableWhenTcpFails() {
        TlsChain c = TlsInspect.classify(ev(false, false, false, true, false, false, "", "", "", null, false), EMPTY);
        assertEquals(TlsInspect.State.UNREACHABLE, c.state());
        assertTrue(c.detail().toLowerCase().contains("tcp"), c.detail());
    }

    @Test
    void unreachableWithBlockingFingerprintWhenHandshakeKilled() {
        TlsChain c = TlsInspect.classify(ev(true, false, true, true, false, false, "", "", "", null, false), EMPTY);
        assertEquals(TlsInspect.State.UNREACHABLE, c.state());
        assertTrue(c.detail().toLowerCase().contains("interrumpió"), c.detail());
    }

    @Test
    void overallVerdictFollowsPrecedence() {
        TlsInspect.Verdict v = TlsInspect.verdict(List.of(
                chain("a", TlsInspect.State.CLEAN),
                chain("b", TlsInspect.State.INTERCEPTED),
                chain("c", TlsInspect.State.ANCHOR_GAP)));
        assertEquals(TlsInspect.State.INTERCEPTED, v.overall());
        assertTrue(v.flaggedHosts().contains("b"));

        TlsInspect.Verdict worst = TlsInspect.verdict(List.of(
                chain("a", TlsInspect.State.ANCHOR_GAP),
                chain("b", TlsInspect.State.DISTRUSTED_BY_WINDOWS),
                chain("c", TlsInspect.State.UNTRUSTED_INTERCEPTOR)));
        assertEquals(TlsInspect.State.UNTRUSTED_INTERCEPTOR, worst.overall());
    }

    @Test
    void unreachableExcludedUnlessAllUnreachable() {
        // UN HOST INALCANZABLE ENTRE LIMPIOS NO DEGRADA EL VEREDICTO
        assertEquals(TlsInspect.State.CLEAN, TlsInspect.verdict(List.of(
                chain("a", TlsInspect.State.CLEAN),
                chain("b", TlsInspect.State.UNREACHABLE))).overall());
        // TODOS INALCANZABLES -> UNREACHABLE
        assertEquals(TlsInspect.State.UNREACHABLE, TlsInspect.verdict(List.of(
                chain("a", TlsInspect.State.UNREACHABLE),
                chain("b", TlsInspect.State.UNREACHABLE))).overall());
    }

    @Test
    void liveCacertsPassSucceedsAndAnchorIsPublic() {
        assumeTrue(TlsInspect.available(), "TLS inspect unavailable");
        TlsInspect.Verdict v = TlsInspect.inspect(RootStore.audit());
        boolean anyReachable = v.chains().stream().anyMatch(c -> c.state() != TlsInspect.State.UNREACHABLE);
        assumeTrue(anyReachable, "no anchor reachable (offline) — skipped");
        // NINGUN HOST DEBE SALIR COMO INTERCEPTADO EN UNA MAQUINA LIMPIA
        for (TlsChain c: v.chains()) {
            assertFalse(c.state() == TlsInspect.State.INTERCEPTED || c.state() == TlsInspect.State.UNTRUSTED_INTERCEPTOR,
                    "unexpected interception on " + c.host() + ": " + c.detail());
        }
        // AL MENOS UN HOST LIMPIO CON UN ANCLA PUBLICA RECUPERADA
        boolean cleanWithAnchor = v.chains().stream()
                .anyMatch(c -> c.state() == TlsInspect.State.CLEAN && c.anchor() != null && !c.anchor().isBlank());
        assertTrue(cleanWithAnchor, "at least one anchor must validate against cacerts+Windows with a recovered public anchor");
    }

    // ===================== HELPERS =====================

    private static Instant old() {
        return Instant.parse("2010-01-01T00:00:00Z");
    }

    private static Instant future() {
        return Instant.parse("2035-01-01T00:00:00Z");
    }

    private static TlsEvidence ev(boolean tcp, boolean capHs, boolean killed, boolean winAvail,
                                  boolean cacertsOk, boolean windowsOk, String anchorSubject, String anchorOrg,
                                  String anchorSpki, Instant anchorNotBefore, boolean anchorInCacerts) {
        Instant now = Instant.now();
        return new TlsEvidence("host", tcp, capHs, killed, winAvail, cacertsOk, windowsOk,
                "CN=leaf", "CN=issuer", "IssuerOrg", 2, "CN=top", "CN=topissuer",
                now.minusSeconds(1000), now.plusSeconds(1000), "TLSv1.3", "TLS_AES_128_GCM_SHA256",
                anchorSubject, anchorOrg, anchorSpki, anchorNotBefore, anchorInCacerts);
    }

    private static TlsChain chain(String host, TlsInspect.State s) {
        return new TlsChain(host, s, "", "", "", "", 0, "", "", null, null, "", "", "");
    }
}
