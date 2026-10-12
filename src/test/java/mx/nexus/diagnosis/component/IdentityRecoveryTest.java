package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class IdentityRecoveryTest {
    @Test
    void asnRetriesAfterTimeoutAndAfterPartialAnswer() {
        Ip ip = Ip.parse("187.191.7.241");
        assertNull(IdentityProbe.asnOf(ip, ignored -> null));
        Asn partial = new Asn(64501, null, Prefix.parse("187.191.0.0/16"), "MX");
        assertEquals(partial, IdentityProbe.asnOf(ip, ignored -> partial));
        Asn complete = new Asn(64501, "Recovered provider", Prefix.parse("187.191.0.0/16"), "MX");
        assertEquals(complete, IdentityProbe.asnOf(ip, ignored -> complete));
        assertEquals(complete, IdentityProbe.asnOf(ip, ignored -> { fail("complete identity should be cached"); return null; }));
        for (String internal: new String[]{"192.168.1.1", "100.64.0.1", "198.51.100.1", "fd00::1"})
            assertNull(IdentityProbe.asnOf(Ip.parse(internal), ignored -> { fail("no registry knows " + internal); return null; }));
    }

    @Test
    void rdapRetriesAfterOutageInsteadOfCachingFailureForever() {
        Ip ip = Ip.parse("187.191.7.242");
        assertNull(Rdap.of(ip, ignored -> null));
        Rdap.Info recovered = new Rdap.Info("Network", "MX", "Recovered provider");
        assertEquals(recovered, Rdap.of(ip, ignored -> recovered));
        assertEquals(recovered, Rdap.of(ip, ignored -> { fail("complete RDAP data should be cached"); return null; }));
    }
}
