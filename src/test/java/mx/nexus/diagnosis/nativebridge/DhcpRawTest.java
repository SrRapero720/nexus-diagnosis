package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.backend.result.LanAnomalies.DhcpScan;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class DhcpRawTest {

    @Test
    void winsockSymbolsBindWithoutOpeningRawSocket() {
        assumeTrue(System.getProperty("os.name", "").startsWith("Windows"));
        assertTrue(DhcpRaw.available());
    }

    @Test
    void impossibleTargetFailsBeforeCaptureOrTransmission() {
        DhcpScan scan = DhcpRaw.audit("{00000000-0000-0000-0000-000000000000}", "192.0.2.1", 4000, 800);
        assertFalse(scan.attempted());
        assertFalse(scan.error().isBlank());
        assertTrue(scan.servers().isEmpty());
    }
}
