package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.Asn;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class IdentityRecoveryTest {
    @Test
    void asnRetriesAfterTimeoutAndAfterPartialAnswer() {
        String ip = "198.51.100.241";
        assertNull(IdentityProbe.asnOf(ip, ignored -> null));
        Asn partial = new Asn(64501, null, "198.51.100.0/24", "MX");
        assertEquals(partial, IdentityProbe.asnOf(ip, ignored -> partial));
        Asn complete = new Asn(64501, "Recovered provider", "198.51.100.0/24", "MX");
        assertEquals(complete, IdentityProbe.asnOf(ip, ignored -> complete));
        assertEquals(complete, IdentityProbe.asnOf(ip, ignored -> { fail("complete identity should be cached"); return null; }));
    }

    @Test
    void rdapRetriesAfterOutageInsteadOfCachingFailureForever() {
        String ip = "198.51.100.242";
        assertNull(Rdap.of(ip, ignored -> null));
        Rdap.Info recovered = new Rdap.Info("Network", "MX", "Recovered provider");
        assertEquals(recovered, Rdap.of(ip, ignored -> recovered));
        assertEquals(recovered, Rdap.of(ip, ignored -> { fail("complete RDAP data should be cached"); return null; }));
    }
}
