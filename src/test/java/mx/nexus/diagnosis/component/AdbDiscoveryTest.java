package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.PTRRecord;
import org.xbill.DNS.SRVRecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AdbDiscoveryTest {
    @Test
    void correlatesPtrSrvTxtAndAddressAcrossPackets() throws Exception {
        Name service = Name.fromString("_adb-tls-connect._tcp.local.");
        Name instance = Name.fromString("adb-serial._adb-tls-connect._tcp.local.");
        Name host = Name.fromString("pixel.local.");
        AdbDiscovery.Collector collector = new AdbDiscovery.Collector();

        Message browse = new Message();
        browse.addRecord(new PTRRecord(service, DClass.IN, 120, instance), Section.ANSWER);
        browse.addRecord(new SRVRecord(instance, DClass.IN, 120, 0, 0, 37123, host), Section.ADDITIONAL);
        browse.addRecord(new TXTRecord(instance, DClass.IN, 120,
                List.of("product_model=Pixel 8", "given_name=Jorge's Pixel")), Section.ADDITIONAL);
        collector.accept(browse, InetAddress.getByName("192.168.1.42"));

        Message address = new Message();
        address.addRecord(new ARecord(host, DClass.IN, 120, InetAddress.getByName("192.168.1.42")), Section.ANSWER);
        collector.accept(address, InetAddress.getByName("192.168.1.42"));

        List<AdbDiscovery.Evidence> found = collector.evidence();
        assertEquals(1, found.size());
        AdbDiscovery.Evidence evidence = found.getFirst();
        assertEquals(List.of(Ip.parse("192.168.1.42")), evidence.addresses());
        assertEquals("Pixel 8", evidence.model());
        assertEquals("Jorge's Pixel", evidence.name());
        assertTrue(evidence.connect());
        assertTrue(evidence.android());
        assertFalse(evidence.pairing());
        assertFalse(evidence.legacy());
    }

    @Test
    void mergesServicesForOneResolvedHostAndUsesSourceOnlyAsFallback() throws Exception {
        Name pairing = Name.fromString("adb-pair._adb-tls-pairing._tcp.local.");
        Name legacy = Name.fromString("adb-old._adb._tcp.local.");
        Name host = Name.fromString("android.local.");
        AdbDiscovery.Collector collector = new AdbDiscovery.Collector();

        Message first = new Message();
        first.addRecord(new PTRRecord(Name.fromString("_adb-tls-pairing._tcp.local."), DClass.IN, 1, pairing),
                Section.ANSWER);
        first.addRecord(new SRVRecord(pairing, DClass.IN, 1, 0, 0, 37124, host), Section.ANSWER);
        first.addRecord(new TXTRecord(pairing, DClass.IN, 1, List.of("model=Phone\nInjected")), Section.ADDITIONAL);
        collector.accept(first, InetAddress.getByName("192.168.1.50"));
        Message second = new Message();
        second.addRecord(new PTRRecord(Name.fromString("_adb._tcp.local."), DClass.IN, 1, legacy), Section.ANSWER);
        second.addRecord(new SRVRecord(legacy, DClass.IN, 1, 0, 0, 5555, host), Section.ANSWER);
        collector.accept(second, InetAddress.getByName("192.168.1.50"));

        AdbDiscovery.Evidence evidence = collector.evidence().getFirst();
        assertEquals(List.of(Ip.parse("192.168.1.50")), evidence.addresses());
        assertEquals("Phone Injected", evidence.model());
        assertTrue(evidence.pairing());
        assertTrue(evidence.legacy());
    }

    @Test
    void sanitizesUntrustedMetadataAndDefensivelyCopiesAddresses() {
        String longValue = "x".repeat(90) + "\u0000";
        List<Ip> mutable = new ArrayList<>(List.of(Ip.parse("2001:db8::5"), Ip.parse("ff02::fb"), Ip.parse("2001:db8::5%7")));
        mutable.add(null);
        AdbDiscovery.Evidence evidence = new AdbDiscovery.Evidence(mutable, longValue, "  A\tB\r\nC  ", false, false, true);
        mutable.clear();
        assertEquals(List.of(Ip.parse("2001:db8::5")), evidence.addresses());
        assertEquals(80, evidence.model().length());
        assertEquals("A B C", evidence.name());
        assertThrows(UnsupportedOperationException.class, () -> evidence.addresses().add(Ip.parse("192.168.1.9")));
    }

    @Test
    void rejectsAnUnsafeDiscoveryWindow() {
        assertThrows(IllegalArgumentException.class, () -> AdbDiscovery.discover(null, 99));
        assertThrows(IllegalArgumentException.class, () -> AdbDiscovery.discover(null, 2001));
    }

    @Test
    void mdnsQueryUsesZeroIdNoRecursionAndTheUnicastResponseBit() {
        Message query = AdbDiscovery.query("_adb-tls-connect._tcp.local.");
        assertEquals(0, query.getHeader().getID());
        assertFalse(query.getHeader().getFlag(Flags.RD));
        assertEquals(1, query.getSection(Section.QUESTION).size());
        assertEquals(DClass.IN | 0x8000, query.getSection(Section.QUESTION).getFirst().getDClass());
    }

    @Test
    void acceptsOnlySourcesInsideTheAdapterOnLinkPrefixes() throws Exception {
        Adapter adapter = adapter();
        assertTrue(AdbDiscovery.onLink(adapter, InetAddress.getByName("192.168.1.42")));
        assertTrue(AdbDiscovery.onLink(adapter, InetAddress.getByName("fe80::42")));
        assertTrue(AdbDiscovery.onLink(adapter, InetAddress.getByName("2806:2f0:71c0:f527::42")));
        assertFalse(AdbDiscovery.onLink(adapter, InetAddress.getByName("192.168.2.42")));
        assertFalse(AdbDiscovery.onLink(adapter, InetAddress.getByName("2001:db8::42")));
    }

    @Test
    void rejectsPtrTargetsThatDoNotBelongToTheClaimedAdbService() throws Exception {
        Name service = Name.fromString("_adb-tls-connect._tcp.local.");
        Name forged = Name.fromString("printer._http._tcp.local.");
        AdbDiscovery.Collector collector = new AdbDiscovery.Collector();
        Message message = new Message();
        message.addRecord(new PTRRecord(service, DClass.IN, 120, forged), Section.ANSWER);

        collector.accept(message, InetAddress.getByName("192.168.1.66"));

        assertTrue(collector.evidence().isEmpty());
    }

    private static Adapter adapter() {
        return new Adapter("Wi-Fi", "Wi-Fi", Mac.parse("AA:BB:CC:DD:EE:FF"), "{12}", Adapter.category(71, "Wi-Fi"),
                true, 71, 12, 42, 1_000_000_000L, 1_000_000_000L, 1500, 1500, 10, 10, true, Ip.parse("192.168.1.1"),
                "", List.of(new AssignedIp(Ip.parse("192.168.1.20"), 24, 4, 3, 3)),
                List.of(new AssignedIp(Ip.parse("fe80::20"), 64, 4, 2, 4),
                        new AssignedIp(Ip.parse("2806:2f0:71c0:f527::20"), 64, 4, 4, 5)), List.of(), List.of(), Ip.parse("192.168.1.1"), Ip.parse("fe80::1"), false, false);
    }
}
