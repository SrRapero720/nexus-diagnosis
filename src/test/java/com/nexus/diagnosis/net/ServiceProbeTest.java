package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.ServiceInfo;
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
import static org.junit.jupiter.api.Assertions.*;

class ServiceProbeTest {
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
        byte[] request = ServiceProbe.ippRequest("192.168.0.67", "/ipp/print");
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
        assertEquals("https://192.168.0.1:8006/", ServiceProbe.portal("192.168.0.1", 8006));
        assertEquals("https://192.168.0.1:5001/", ServiceProbe.portal("192.168.0.1", 5001));
        assertEquals("http://192.168.0.1:5000/", ServiceProbe.portal("192.168.0.1", 5000));
        assertEquals("https://[2001:db8::1]/", ServiceProbe.portal("2001:db8::1", 443));
        assertEquals("", ServiceProbe.portal("example.com", 80));
        assertEquals("", ServiceProbe.portal("192.168.0.1", 9100));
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
