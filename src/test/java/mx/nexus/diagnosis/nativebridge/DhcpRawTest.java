package mx.nexus.diagnosis.nativebridge;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class DhcpRawTest {

    @Test
    void winsockSymbolsBindWithoutOpeningRawSocket() {
        assumeTrue(System.getProperty("os.name", "").startsWith("Windows"));
        assertTrue(DhcpRaw.available());
    }
}
