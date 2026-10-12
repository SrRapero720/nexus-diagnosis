package mx.nexus.diagnosis.config;

import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;
import me.srrapero720.waterconfig.api.ICodec;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.ServiceLoader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DnsCodecTest {
    private final DnsCodec codec = new DnsCodec();

    @Test
    void persistedTextRoundTripsNameAndServers() {
        Dns local = Dns.of("Router de casa", List.of(Ip.parse("192.168.1.254")));
        assertEquals("Router de casa; 192.168.1.254", codec.encode(local));
        assertEquals(local, codec.decode(codec.encode(local)));
        Dns pair = Dns.of("Cloudflare", List.of(Ip.parse("1.1.1.1"), Ip.parse("2606:4700:4700::1111")));
        assertEquals(pair, codec.decode("Cloudflare;1.1.1.1 , 2606:4700:4700::1111"));
        assertEquals("cloudflare-dns.com", codec.decode("Mío; 1.0.0.1").tls());
    }

    @Test
    void malformedTextIsRejectedInsteadOfGuessed() {
        for (String invalid: new String[]{null, "", "1.1.1.1", "; 1.1.1.1", "Nombre;", "Nombre; 999.1.1.1", "Nombre; 1.1.1.1,,8.8.8.8"})
            assertNull(codec.decode(invalid), String.valueOf(invalid));
    }

    @Test
    void waterconfigDiscoversTheCodecAsAService() {
        assertTrue(ServiceLoader.load(ICodec.class).stream().anyMatch(provider -> provider.type() == DnsCodec.class));
    }
}
