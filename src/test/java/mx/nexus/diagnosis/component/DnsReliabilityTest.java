package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.Message;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Type;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.concurrent.TimeoutException;
import static org.junit.jupiter.api.Assertions.*;

class DnsReliabilityTest {
    @Test
    void dnsjavaTotalDeadlineIsReportedAsTimeout() {
        SimpleResolver resolver = new SimpleResolver(new InetSocketAddress(InetAddress.getLoopbackAddress(), 53)) {
            @Override public Message send(Message query) throws IOException {
                throw new IOException("DNS deadline", new TimeoutException());
            }
        };
        assertEquals(DnsCheck.Status.TIMEOUT, DnsCheck.ask(resolver, "example.test", Type.A, false).status());
    }

    @Test
    void invalidInputsDoNotBecomeAnUnrelatedSuccessfulAQuery() {
        assertEquals(DnsCheck.Status.ERROR, DnsCheck.query(Ip.LOOPBACK, "example.test", "not-a-record", 20).status());
        assertEquals(DnsCheck.Status.ERROR, DnsCheck.query(null, "example.test", "A", 20).status());
        assertEquals(DnsCheck.Status.ERROR, DnsCheck.query(Ip.LOOPBACK, "", "A", 20).status());
        assertEquals(Type.AAAA, DnsCheck.xtype("aaaa"));
    }
}
