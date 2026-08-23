package com.nexus.diagnosis.win;

import com.nexus.diagnosis.TestShell;
import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Pruebas de la auditoria del almacen de raices: los conteos de LocalMachine y CurrentUser se cruzan POR
 * SEPARADO contra su ruta homologa de PowerShell (nunca la vista fusionada), y las reglas de baseline-diff y
 * de raiz sospechosa se prueban puras con entradas sinteticas. Se saltan si crypt32 no esta disponible.
 */
class RootStoreTest {

    // GROUND TRUTH POR X509Store (.NET): LA MISMA TIENDA QUE crypt32, SIN DEPENDER DE LA PSDrive Cert: (AUSENTE EN powershell -NoProfile)
    private static long storeCount(String location) {
        return TestShell.firstLong(TestShell.ps("$s=New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','"
                + location + "');$s.Open('ReadOnly');$s.Certificates.Count;$s.Close()"));
    }

    @Test
    void localMachineCountMatchesPowerShell() {
        assumeTrue(RootStore.available(), "crypt32 binding unavailable");
        RootStore.Audit a = RootStore.audit();
        long ps = storeCount("LocalMachine");
        assumeTrue(ps > 0, "PowerShell reported no LocalMachine roots");
        assertEquals(ps, a.lmTotal(), "LocalMachine root count must match X509Store Root/LocalMachine");
    }

    @Test
    void currentUserCountMatchesPowerShell() {
        assumeTrue(RootStore.available(), "crypt32 binding unavailable");
        RootStore.Audit a = RootStore.audit();
        long ps = storeCount("CurrentUser");
        assumeTrue(ps > 0, "PowerShell reported no CurrentUser roots");
        assertEquals(ps, a.cuTotal(), "CurrentUser root count must match X509Store Root/CurrentUser");
    }

    @Test
    void outsideBaselineRootsAreSelfSignedAndSuspiciousIsSubset() {
        assumeTrue(RootStore.available(), "crypt32 binding unavailable");
        RootStore.Audit a = RootStore.audit();
        for (RootStore.RootCert c: a.outsideBaseline()) assertTrue(c.selfSigned(),
                "baseline-diff roots must be self-signed: " + c.subjectCn());
        for (RootStore.RootCert c: a.suspicious()) assertTrue(a.outsideBaseline().contains(c),
                "every suspicious root must be in the outside-baseline bucket: " + c.subjectCn());
        // USER-INSTALLED = PRESENTE EN CU Y AUSENTE EN LM; NUNCA MAS QUE EL TOTAL DE CU
        assertTrue(a.userInstalled().size() <= a.cuTotal());
    }

    @Test
    void matchesInspectorNamesVendorsNotPublicCas() {
        assertTrue(RootStore.matchesInspector("CN=FortiGate CA, O=Fortinet Ltd"));
        assertTrue(RootStore.matchesInspector("CN=Kaspersky Anti-Virus Personal Root"));
        assertTrue(RootStore.matchesInspector("CN=ESET SSL Filter CA"));
        assertTrue(RootStore.matchesInspector("CN=DO_NOT_TRUST_FiddlerRoot"));
        assertFalse(RootStore.matchesInspector("CN=DigiCert Global Root G2, O=DigiCert Inc"));
        assertFalse(RootStore.matchesInspector("CN=ISRG Root X1, O=Internet Security Research Group"));
    }

    @Test
    void suspiciousRuleFiresOnSupportingSignals() {
        Instant now = Instant.now();
        Instant y2010 = Instant.parse("2010-01-01T00:00:00Z");
        Instant y2028 = Instant.parse("2028-01-01T00:00:00Z");   // 18 ANIOS: NO ES SPAN DESMEDIDO
        Instant y2050 = Instant.parse("2050-01-01T00:00:00Z");   // 40 ANIOS DESDE 2010: DESMEDIDO
        // SENALES FUERTES: BASTAN SOLAS
        assertTrue(RootStore.suspicious("CN=Zscaler Root CA", "CN=Zscaler", y2010, y2028, false));
        assertTrue(RootStore.suspicious("CN=Neutral", "CN=Neutral", y2010, y2028, true));
        // SENALES DEBILES JUNTAS: RECIEN EMITIDA Y CON UNA VALIDEZ DE 40 ANIOS
        assertTrue(RootStore.suspicious("CN=Neutral", "CN=Neutral", now.minusSeconds(3600), now.plus(Duration.ofDays(365 * 40)), false));
        // UNA SOLA SENAL DEBIL NO BASTA: LAS CA PUBLICAS LEGITIMAS DISPARAN AMBAS POR SEPARADO
        assertFalse(RootStore.suspicious("CN=Neutral", "CN=Neutral", now.minusSeconds(3600), y2050, false));
        assertFalse(RootStore.suspicious("CN=Neutral", "CN=Neutral", y2010, y2050, false));
        // LIMPIO: RAIZ VIEJA, SIN FABRICANTE, SIN ORIGEN DE USUARIO Y SPAN NORMAL
        assertFalse(RootStore.suspicious("CN=Old Neutral Root", "CN=Old Neutral Root", y2010, y2028, false));
    }

    @Test
    void dnParserExtractsCnAndOrg() {
        assertEquals("Fortinet CA", RootStore.cn("CN=Fortinet CA,O=Fortinet Ltd,C=US"));
        assertEquals("Fortinet Ltd", RootStore.org("CN=Fortinet CA,O=Fortinet Ltd,C=US"));
        // COMA ESCAPADA DENTRO DEL VALOR NO PARTE EL RDN
        assertEquals("Acme, Inc", RootStore.cn("CN=Acme\\, Inc,O=Acme"));
        assertEquals("", RootStore.cn("O=NoCommonName,C=US"));
    }
}
