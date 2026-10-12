package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.ServiceInfo;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Section;
import org.xbill.DNS.SRVRecord;
import org.xbill.DNS.TXTRecord;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class ServiceProbeTest {
    @Test
    void remoteMacAndIpv6MustBelongToTheQueriedRemoteInterface() throws Exception {
        String column = "1.3.6.1.2.1.4.34.1.3", index = "1.3.6.1.2.1.4.20.1.2.192.168.0.60";
        String foreign = column + ".2.16.32.1.0.0.0.0.0.0.0.0.0.0.0.0.0.10";
        String own = column + ".2.16.32.1.0.0.0.0.0.0.0.0.0.0.0.0.0.60";
        AtomicInteger queries = new AtomicInteger();
        var identity = ServiceProbe.interfaceIdentity(List.of(index), column, request -> {
            int id = ByteBuffer.wrap(request).getInt(17);
            return switch (queries.incrementAndGet()) {
                case 1 -> response(id, index, 2, new byte[]{7});
                case 2 -> response(id, "1.3.6.1.2.1.2.2.1.6.7", 4, HexFormat.of().parseHex("7c5758b45b12"));
                case 3 -> response(id, foreign, 2, new byte[]{8});
                case 4 -> response(id, own, 2, new byte[]{7});
                default -> response(id, "1.3.6.1.2.1.4.34.1.4.1.4.192.168.0.60", 2, new byte[]{7});
            };
        }, System.nanoTime() + 1_000_000_000L);
        assertEquals(Mac.parse("7C:57:58:B4:5B:12"), identity.mac());
        assertEquals(1, identity.addresses().size());
        assertEquals(Ip.parse("2001::3c"), identity.addresses().getFirst());
        assertEquals(5, queries.get());
    }

    private static byte[] response(int id, String oid, int type, byte[] data) {
        ByteArrayOutputStream key = new ByteArrayOutputStream();
        String[] parts = oid.split("\\.");
        key.write(43);
        for (int i = 2; i < parts.length; i++) {
            int value = Integer.parseInt(parts[i]);
            if (value >= 128) key.write((value >>> 7) | 128);
            key.write(value & 127);
        }
        byte[] binding = tlv(0x30, tlv(6, key.toByteArray()), tlv(type, data));
        return tlv(0x30, tlv(2, new byte[]{1}), tlv(4, "public".getBytes(StandardCharsets.US_ASCII)),
                tlv(0xA2, tlv(2, ByteBuffer.allocate(4).putInt(id).array()), tlv(2, new byte[]{0}), tlv(2, new byte[]{0}), tlv(0x30, binding)));
    }

    private static byte[] tlv(int type, byte[]... values) {
        ByteArrayOutputStream payload = new ByteArrayOutputStream();
        for (byte[] value: values) payload.writeBytes(value);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(type); out.write(payload.size()); out.writeBytes(payload.toByteArray());
        return out.toByteArray();
    }

    @Test
    void ippModelsIdentifyPrintersWithoutAnOuiOrReverseDnsName() throws Exception {
        for (String model: List.of("Hewlett-Packard HP LaserJet Professional P1102w", "HP LaserJet Flow MFP E52645", "Brother MFC-L8900CDW")) {
            ServiceInfo result = ServiceProbe.ippInfo(ipp(model));
            assertTrue(result.printer());
            assertEquals(model, result.model());
            assertEquals("NPI123.local", result.hostname());
            assertEquals(DeviceKind.PRINTER, DeviceKind.classify(null, "NPI123", false, false, result));
        }
        assertEquals(DeviceKind.LAPTOP, DeviceKind.classify("HP", "laptop-1", false, false, ServiceInfo.NONE));
    }

    @Test
    void ippRequestsOnlyAttributesAndRejectsIncompleteReplies() throws Exception {
        byte[] request = ServiceProbe.ippRequest(Ip.parse("192.168.0.67"), "/ipp/print");
        assertEquals(0x000B, ByteBuffer.wrap(request).getShort(2));
        assertTrue(new String(request, StandardCharsets.UTF_8).contains("requested-attributes"));
        byte[] response = ipp("HP LaserJet E52645");
        for (int length = 0; length < response.length; length++)
            assertEquals(ServiceInfo.NONE, ServiceProbe.ippInfo(Arrays.copyOf(response, length)), "truncated at " + length);
        response[0] = 0x7F;
        assertEquals(ServiceInfo.NONE, ServiceProbe.ippInfo(response));
    }

    @Test
    void mdnsExtractsTheAnnouncedPrinterModelAndHost() throws Exception {
        Message response = new Message(0);
        Name service = Name.fromString("Office._ipp._tcp.local.");
        response.addRecord(new SRVRecord(service, DClass.IN, 120, 0, 0, 631, Name.fromString("NPI123.local.")), Section.ANSWER);
        response.addRecord(new TXTRecord(service, DClass.IN, 120,
                List.of("usb_MFG=HP", "usb_MDL=E52645", "ty=HP LaserJet Flow MFP E52645")), Section.ADDITIONAL);
        ServiceInfo info = ServiceProbe.mdnsInfo(response);
        assertTrue(info.printer());
        assertEquals("HP", info.vendor());
        assertEquals("HP LaserJet Flow MFP E52645", info.model());
        assertEquals("NPI123.local", info.hostname());
    }

    @Test
    void snmpResponseValidatesItsTransactionAndExtractsPrinterMibIdentity() {
        byte[] packet = HexFormat.of().parseHex("3081aa02010104067075626c6963a2819c02012a020100020100308190"
                + "301e06082b0601020101010004124850204c617365724a657420453532363435"
                + "301206082b0601020101050004064e5049313233"
                + "3018060b2b0601020119030201020106092b0601020119030105"
                + "3021060b2b0601020119030201030104124850204c617365724a657420453532363435"
                + "301d060b2b060102012b0501011001040e4f6666696365207072696e746572");
        ServiceInfo result = ServiceProbe.snmpInfo(packet, 42);
        assertTrue(result.printer());
        assertEquals("HP LaserJet E52645", result.model());
        assertEquals("NPI123", result.hostname());
        assertEquals("HP", result.vendor());
        assertEquals(ServiceInfo.NONE, ServiceProbe.snmpInfo(packet, 43));
        assertEquals(ServiceInfo.NONE, ServiceProbe.snmpInfo(Arrays.copyOf(packet, packet.length - 1), 42));
    }

    @Test
    void portalUrlsUseObservedServicePortsAndLiteralAddresses() {
        assertEquals("https://192.168.0.1:8006/", ServiceProbe.portal(Ip.parse("192.168.0.1"), 8006));
        assertEquals("https://192.168.0.1:5001/", ServiceProbe.portal(Ip.parse("192.168.0.1"), 5001));
        assertEquals("http://192.168.0.1:5000/", ServiceProbe.portal(Ip.parse("192.168.0.1"), 5000));
        assertEquals("https://[2001:db8::1]/", ServiceProbe.portal(Ip.parse("2001:db8::1"), 443));
        assertEquals("", ServiceProbe.portal(Ip.parse("example.com"), 80));
        assertEquals("", ServiceProbe.portal(Ip.parse("192.168.0.1"), 9100));
    }

    private static byte[] ipp(String model) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.write(new byte[]{1, 1, 0, 0, 0, 0, 0, 1, 4});
        for (String[] attribute: List.of(new String[]{"printer-name", "Office"}, new String[]{"printer-make-and-model", model},
                new String[]{"printer-uri-supported", "ipp://NPI123.local:631/ipp/print"})) {
            byte[] name = attribute[0].getBytes(StandardCharsets.UTF_8), value = attribute[1].getBytes(StandardCharsets.UTF_8);
            out.writeByte(attribute[0].equals("printer-uri-supported") ? 0x45 : 0x41);
            out.writeShort(name.length); out.write(name); out.writeShort(value.length); out.write(value);
        }
        out.writeByte(3);
        return bytes.toByteArray();
    }
}
