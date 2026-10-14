package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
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
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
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
            assertEquals(DeviceKind.PRINTER, DeviceKind.classify(null, "NPI123", false, HostEvidence.NONE, result));
        }
        assertEquals(DeviceKind.LAPTOP, DeviceKind.classify("HP", "laptop-1", false, HostEvidence.NONE, ServiceInfo.NONE));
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

    @Test
    void tlsCertificatesNameTheDeviceAndItsVendorButNeverOpenSslPlaceholders() throws Exception {
        // AUTOFIRMADOS REALES DEL TIPO QUE PRESENTAN PROXMOX, TP-LINK, TRUENAS Y UN OPENSSL SIN RELLENAR
        ServiceInfo proxmox = ServiceProbe.certificateInfo(certificate(PROXMOX));
        assertEquals("Proxmox Virtual Environment", proxmox.vendor());
        assertEquals("pve.not48", proxmox.name());
        assertEquals("pve.not48", proxmox.hostname());
        assertEquals("TLS", proxmox.source());
        assertFalse(proxmox.printer());
        ServiceInfo tplink = ServiceProbe.certificateInfo(certificate(TPLINK));
        assertEquals("", tplink.vendor(), "a self-signed subject without O proves no vendor");
        assertEquals("TP-Link", tplink.name(), "its CN still names the device");
        assertEquals("TP-Link", tplink.hostname());
        ServiceInfo truenas = ServiceProbe.certificateInfo(certificate(TRUENAS));
        assertEquals("iXsystems", truenas.vendor());
        assertEquals("", truenas.name(), "localhost never names a device");
        assertEquals(ServiceInfo.NONE, ServiceProbe.certificateInfo(certificate(PLACEHOLDER)), "OpenSSL placeholders and an IP CN say nothing");
    }

    private static X509Certificate certificate(String base64) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(Base64.getDecoder().decode(base64)));
    }

    private static final String PROXMOX = "MIIDhDCCAmygAwIBAgIQetRPPChmGJJDvOJyCn7Z8jANBgkqhkiG9w0BAQsFADBVMRkwFwYDVQQLDBBQVkUgQ2x1c3RlciBOb2RlMSQwIgYDVQQKDBtQcm94bW94IFZpcnR1YWwgRW52aXJvbm1lbnQxEjAQBgNVBAMMCXB2ZS5ub3Q0ODAeFw0yNjEwMTMxNDEwNTNaFw0yNzEwMTMxNDIwNTJaMFUxGTAXBgNVBAsMEFBWRSBDbHVzdGVyIE5vZGUxJDAiBgNVBAoMG1Byb3htb3ggVmlydHVhbCBFbnZpcm9ubWVudDESMBAGA1UEAwwJcHZlLm5vdDQ4MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqj6x+g97DaQMoM2nE6RaqCNimS6lD6hwlRgPCbUAoCDRzsuueLsCLOw6nGtU8RjaRWbZuKAB3Ku+ebloZkaX1LuUhTbsgN0pwxzKH4f6Q6CeIjQPwpJkKrIjCEqxfN4Y99EDqdY4+/cUWK6xh6VBYWAHIeDlxQyJ1SDksTN8Bb5jjKwg6Q0lMZBc2QPfISZlaODY17jXIpWs9hqArePC5+CqOeNzl2+7TQKnkQoX+8Ih3meTYo06AUabzohwbdkllBknNoHBr6z4eRNnliDg+JDDUd2B669bRCB6rWXFIMAFBeiQ7eBoYRDJ7K/4EE+CEM3XFn426KNOC44SNBMh/QIDAQABo1AwTjAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMBMB0GA1UdDgQWBBRyhdgvnOX0qJ9oUaGvbQzRv9ae2zANBgkqhkiG9w0BAQsFAAOCAQEAZ5xp5I4l8vgRXFC/boGTyy4PXWSH781grLxq4wIeqFgYZXMzQdUPFSOVmV8To7PLBBwPtfBqke/2srW6LkrojwVOisOG87rn1rf85s1v9Oeg3X5AhCx2flff4iEt2bEtIXB3JLeDqYMA+LwY1HqvCrk4qAF3iHmkZ55rxbLUDEht9MsucDovcbTpj0GGHUT8Af2qLYjwwqipqSTtMMa69IQOEgTn17xcUG/NWq4hjPhWBJ8pvGd5bdkIXXJreX9lrryC46TXKazTEeanaekTZRox8jRVDO2RIzEaxhpTSqoDCtN9iD5jdMdZHAKxFmj6Sq7J9VEo40biSQvclKL2Vg==";
    private static final String TPLINK = "MIIDZDCCAkygAwIBAgIQSwBQ6mgIRrVIqGO5qIzmtzANBgkqhkiG9w0BAQsFADBFMQswCQYDVQQGEwJDTjERMA8GA1UECAwIU2hlblpoZW4xETAPBgNVBAcMCFNoZW5aaGVuMRAwDgYDVQQDDAdUUC1MaW5rMB4XDTI2MTAxMzE0MTA1NFoXDTI3MTAxMzE0MjA1NFowRTELMAkGA1UEBhMCQ04xETAPBgNVBAgMCFNoZW5aaGVuMREwDwYDVQQHDAhTaGVuWmhlbjEQMA4GA1UEAwwHVFAtTGluazCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANTWPpgh2kDMFvN6IguAMvglMc0HGX1XlF+cgSZ0eCHay2cCCHQcZ0e7Nq4oEUIK0kTU5zuPP/6aE60HhiZAOzlZLEx30CPQntb64HnIZpd/sb5CnEs9llUQPYypYdRwpdiGUUF48K73u8P5gaGhjDukM+fDRTP144Fg4qONPfFXH8eApRQPA791CVXJQVnS5FfEBSHWF6h8tZkt9rV1OKS5ffIJyOOg+S5fPpx3sAgwRLOqeYwudnn5tZuvCl5lJpZDXwk9h7uwPHTcGnVJAqDzZkHouZofmzB7P54JbFxHJrac9XyaH7w0/KyxSFLLdIAzqGCTtTyVENblCk+fpSUCAwEAAaNQME4wDgYDVR0PAQH/BAQDAgeAMB0GA1UdJQQWMBQGCCsGAQUFBwMCBggrBgEFBQcDATAdBgNVHQ4EFgQUAt55Duqjn6OIC6dyLaWVMYzJfUkwDQYJKoZIhvcNAQELBQADggEBANMmHBHV+JglkF5CXTjiyOhUC6qpR9Kr93ArJO8oc+sCKiP7GtafBq+U+j+NK6bVjTm2+kdJeX8Omi1YFgW5NQIywdgPKCDqVkonnEh1PmtEt8J4FgVBbI4Pitwa2VQqOS6eb/j2axfjA6fHt/4SoT0vwUzryRc5eDpcMdTYHL39gHBk2KnYvk0ZGwkugwEPH/yf93ndoqYpXnWYV7gm1qUHTFnRZsN6yYn4fFbDjtbYAaRoU1sT1KQrN3yIP9Aeoj+sFL593EidVn/LFvyQ1qGYjjP/tCIiwHqTABBkq9vpoc9jb+wUMPdqJiMcWY2SJ9KMTgJvJIaWu+6M1eChaS0=";
    private static final String TRUENAS = "MIIDijCCAnKgAwIBAgIQRvcWL1WlwLdG4WyZyDSDLTANBgkqhkiG9w0BAQsFADBYMQswCQYDVQQGEwJVUzEhMB8GCSqGSIb3DQEJARYSaW5mb0BpeHN5c3RlbXMuY29tMRIwEAYDVQQKDAlpWHN5c3RlbXMxEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEwMTMxNDEwNTVaFw0yNzEwMTMxNDIwNTVaMFgxCzAJBgNVBAYTAlVTMSEwHwYJKoZIhvcNAQkBFhJpbmZvQGl4c3lzdGVtcy5jb20xEjAQBgNVBAoMCWlYc3lzdGVtczESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuii1Tq+QKGVwUsWSqP6LOZ+h8EKlBW2sHxckgBBg1T7WvnzlB0OtawbZYCXglKCM1bCJhstsuvPB96Mo0sLb94ydOwH7pHjL31IIq3SyXJSpypbSkKtRuLkQLFjW6EHKsXC0NCkVswNOeiLfbwrr4TgkGNdzSaDgittSVgidpY0xphnZBOV4tmo/i+8WPphpQC72Cmjzl+ejFs/l+FP9W7mAhDBdgTnUIdsryp5CYobqdjRIhTvGXmnrt13eJ731sRvszew0lz21eF5S3GowNPyMNmR1nm0WsxQqtPJFznuKNvj+j5FzVntmHr/3MRcgEijhQcPNxS7Geu0yyxx5EQIDAQABo1AwTjAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMBMB0GA1UdDgQWBBRLGGp5/tW1dbnb7ddfMNyZNxkm8TANBgkqhkiG9w0BAQsFAAOCAQEAlEKfUvB4p3tJxC2/xp3HCHdE9Bbc+wImHs2Hz6I0X673tpZtY7XBRsSyMGw9kjklbj3h9LUg/omIlST9QfyN1wzXAApmQ6t6Va2whBGTPct94g5HgXGSQtZu57J7/3cpXZEJzqkJfr5o6+FKOevU481EXGOVaoUOxkc5C2vlJAEC9iDolcCfbyWXrp9EIoqUm+gdeyeTB8Zo64kaf1tmuSOZ+5hd0spiqVu1AkYdP1jJseBa183AS/Q454ivmgNXDyzkmnTOEVbVfnWMwTEfPtUZNvMg639gos5o2Z6x00PxMTGXqhuwv6W1+V1XaKUEF+JikqOmAN9Fl4Ayz3enMA==";
    private static final String PLACEHOLDER = "MIIDkDCCAnigAwIBAgIQUdrWoCSeH7tAR5j2JlTlGjANBgkqhkiG9w0BAQsFADBbMQswCQYDVQQGEwJBVTETMBEGA1UECAwKU29tZS1TdGF0ZTEhMB8GA1UECgwYSW50ZXJuZXQgV2lkZ2l0cyBQdHkgTHRkMRQwEgYDVQQDDAsxOTIuMTY4LjAuOTAeFw0yNjEwMTMxNDEwNTZaFw0yNzEwMTMxNDIwNTZaMFsxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQxFDASBgNVBAMMCzE5Mi4xNjguMC45MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyGXsh+LNYSHrh2JpBkfLJ0XMvCz7ReOXGj6Osuq4tG7OA02Be65q3DFedhkZ53e1gXgnuwK9Wmr+hBjFt1hFx+5D/HidGAkOGrQtyTyvvzXzsWt7LICRnRBBPX05RyMmlqPQXMKu7aY/NkqvymEXUccBsW/Ll5RFwRAVn0w6dhh57a9FhQeY2Cjitxu1iFa+YH0p8n/bHDUE819gbcKbsJeTkRRlw3370RWPITWKjLib+fPNskfmXNBITvF+VQKE1PCt+ScJCyhB2VIfeCIT5TADi5MBsPcti9JCIrmlLUnq2Kyv/TYrpqemHC4HXdCMu1ey7Rj0a/i/OLGB8aPDuQIDAQABo1AwTjAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMBMB0GA1UdDgQWBBQPc8d7wKrvt+H3ZEwh600+q3s/pjANBgkqhkiG9w0BAQsFAAOCAQEAV5WpdDjm1o7r38+dggNkZU6ZcNYI292dnXbPdZRL1EJfNE4DS2wnYFiM5KhSIi8ckkQs4CyPf25tW4hHMSTKz/U6s//AsBwb3HOWayydDasyG+HfU+FTyUvnNPCjp+lsQPw+2RqwaIutLTBvk93wQynrzMzeAmIenFv8dMZGIfLy4s3oW/67eGdJyWhiQhAsREmf4rysuaWWV/o2ME1uwGkIdZeRbsm+b9crwcL0RiAUcJEtHb/poiHDPTCZI/vrWZSB7gs0AAaJXE+EIpZ9ZM7bqr08//pLPSjE0Fvg2fMIZPbu0niZj/+x5LstNYPlz4QeJSyzQtdP2bWBoumZug==";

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
