package mx.nexus.diagnosis.backend;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import mx.nexus.diagnosis.backend.result.LanAnomalies.DhcpScan;
import mx.nexus.diagnosis.backend.result.LanAnomalies.DhcpServer;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DhcpProbeTest {
    private static final int XID = 0x13579BDF;
    private static final String MAC = "02:11:22:33:44:55", LOCAL = "192.168.50.20";
    private static final byte[] MAC_BYTES = {2, 17, 34, 51, 68, 85};

    @Test
    void informCarriesRealClientIdentityAndValidUdpChecksum() {
        byte[] udp = DhcpProbe.inform(LOCAL, MAC, XID);
        assertEquals(308, udp.length);
        assertEquals(68, u16(udp, 0));
        assertEquals(67, u16(udp, 2));
        assertEquals(udp.length, u16(udp, 4));
        assertEquals(0, DhcpProbe.checksum(ip(LOCAL), ip("255.255.255.255"), udp, 0, udp.length));
        assertEquals(1, udp[8] & 0xFF);
        assertEquals(XID, i32(udp, 12));
        assertEquals(LOCAL, address(udp, 20));
        for (int i = 0; i < MAC_BYTES.length; i++) assertEquals(MAC_BYTES[i], udp[36 + i]);
        assertEquals(99, udp[244] & 0xFF);
        assertEquals(130, udp[245] & 0xFF);
        assertEquals(83, udp[246] & 0xFF);
        assertEquals(99, udp[247] & 0xFF);
        assertEquals(53, udp[248] & 0xFF);
        assertEquals(8, udp[250] & 0xFF);
    }

    @Test
    void ackParserExtractsServerAndNetworkOptions() {
        byte[] packet = reply(5, "192.168.50.1", "", "255.255.255.0", "192.168.50.1",
                List.of("1.1.1.1", "8.8.8.8"), 0, false);
        DhcpServer server = DhcpProbe.parse(packet, packet.length, XID, MAC_BYTES, ip(LOCAL), false);
        assertNotNull(server);
        assertEquals("192.168.50.1", server.serverId());
        assertEquals("192.168.50.1", server.source());
        assertEquals("", server.offeredIp());
        assertEquals("255.255.255.0", server.subnetMask());
        assertEquals("192.168.50.1", server.gateway());
        assertEquals(List.of("1.1.1.1", "8.8.8.8"), server.dns());
        assertEquals("lan", server.domain());
        assertEquals("036c616e00", server.search());
        assertEquals("http://wpad/", server.wpad());
        assertEquals(List.of("00c0a83201"), server.routes());
        assertEquals(0, server.leaseSeconds());
        assertTrue(DhcpProbe.udpChecksumValid(packet, packet.length));
    }

    @Test
    void offerIsParsedOnlyWhenExplicitlyAllowed() {
        byte[] packet = reply(2, "192.168.50.2", "192.168.50.99", "255.255.255.0", "192.168.50.1",
                List.of("9.9.9.9"), 3600, false);
        assertNull(DhcpProbe.parse(packet, packet.length, XID, MAC_BYTES, ip(LOCAL), false));
        DhcpServer offer = DhcpProbe.parse(packet, packet.length, XID, MAC_BYTES, ip(LOCAL), true);
        assertNotNull(offer);
        assertEquals("192.168.50.99", offer.offeredIp());
        assertEquals(3600, offer.leaseSeconds());
    }

    @Test
    void optionOverloadIsBoundedAndReadFromFileField() {
        byte[] packet = reply(5, "192.168.50.3", "", "255.255.255.0", "192.168.50.1",
                List.of(), 0, true);
        DhcpServer server = DhcpProbe.parse(packet, packet.length, XID, MAC_BYTES, ip(LOCAL), false);
        assertNotNull(server);
        assertEquals(List.of("4.4.4.4"), server.dns());
    }

    @Test
    void missingServerIdentifierFallsBackToPacketSource() {
        byte[] packet = reply(5, "192.168.50.7", "", "255.255.255.0", "192.168.50.1",
                List.of(), 0, false);
        int optionAt = 20 + 8 + 240;
        packet[optionAt + 3] = (byte) 200;
        packet[20 + 6] = packet[20 + 7] = 0;
        DhcpServer server = DhcpProbe.parse(packet, packet.length, XID, MAC_BYTES, ip(LOCAL), false);
        assertNotNull(server);
        assertEquals("192.168.50.7", server.serverId());
        assertEquals(server.source(), server.serverId());
    }

    @Test
    void collectorDeduplicatesAndCapsEightServers() {
        DhcpProbe.Collector collector = DhcpProbe.collector(XID, MAC, LOCAL);
        byte[] first = reply(5, "192.168.50.1", "", "", "", List.of(), 0, false);
        byte[] richer = reply(5, "192.168.50.1", "", "255.255.255.0", "192.168.50.1",
                List.of("1.1.1.1"), 0, false);
        collector.accept(first, first.length);
        collector.accept(richer, richer.length);
        byte[] inconsistent = reply(5, "192.168.50.1", "", "255.255.255.0", "192.168.50.254",
                List.of("1.1.1.1"), 0, false);
        collector.accept(inconsistent, inconsistent.length);
        for (int i = 2; i <= 10; i++) {
            byte[] packet = reply(5, "192.168.50." + i, "", "255.255.255.0", "192.168.50.1",
                    List.of("1.1.1.1"), 0, false);
            collector.accept(packet, packet.length);
        }
        DhcpScan scan = collector.result();
        assertEquals(8, scan.servers().size());
        assertEquals("255.255.255.0", scan.servers().getFirst().subnetMask());
        assertEquals(List.of("1.1.1.1"), scan.servers().getFirst().dns());
        assertTrue(scan.identityConflict());
        assertTrue(DhcpProbe.divergent(scan));
    }

    @Test
    void divergenceUsesOnlyKnownNetworkConfiguration() {
        DhcpServer a = new DhcpServer("192.168.50.1", "192.168.50.1", "", "255.255.255.0",
                "192.168.50.1", List.of("1.1.1.1", "8.8.8.8"), "", "", "", List.of(), 0);
        DhcpServer same = new DhcpServer("192.168.50.2", "192.168.50.2", "", "255.255.255.0",
                "192.168.50.1", List.of("1.1.1.1", "8.8.8.8"), "", "", "", List.of(), 0);
        DhcpServer otherDns = new DhcpServer("192.168.50.3", "192.168.50.3", "", "255.255.255.0",
                "192.168.50.1", List.of("9.9.9.9"), "", "", "", List.of(), 0);
        DhcpServer incomplete = new DhcpServer("192.168.50.4", "192.168.50.4", "", "", "", List.of(),
                "", "", "", List.of(), 0);
        assertFalse(DhcpProbe.divergent(new DhcpScan(1, true, "", false, List.of(a, same))));
        assertTrue(DhcpProbe.divergent(new DhcpScan(1, true, "", false, List.of(a, otherDns))));
        assertTrue(DhcpProbe.divergent(new DhcpScan(1, true, "", false, List.of(a, incomplete))));
    }

    @Test
    void helperCodecRoundTripsAndRejectsTrailingOrMalformedPayloads() {
        DhcpServer server = new DhcpServer("192.168.50.1", "192.168.50.1", "", "255.255.255.0",
                "192.168.50.1", List.of("1.1.1.1", "8.8.8.8"), "lan", "00", "http://wpad/",
                List.of("18c0a80101"), 0);
        DhcpScan scan = new DhcpScan(123, true, "", true, List.of(server));
        byte[] encoded = DhcpProbe.encode(scan);
        assertEquals(scan, DhcpProbe.decode(encoded));

        byte[] trailing = Arrays.copyOf(encoded, encoded.length + 1);
        assertNull(DhcpProbe.decode(trailing));
        assertNull(DhcpProbe.decode(new byte[]{1, 0, 0, 0}));
    }

    @Test
    void maximumDhcpAuditFitsTheBoundedHelperResponse() {
        List<DhcpServer> servers = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            servers.add(new DhcpServer("1".repeat(64), "2".repeat(64), "3".repeat(64), "4".repeat(64),
                    "5".repeat(64), List.of("6".repeat(64), "7".repeat(64), "8".repeat(64), "9".repeat(64)),
                    "d".repeat(128), "s".repeat(256), "w".repeat(256),
                    List.of("a".repeat(512), "b".repeat(512)), Long.MAX_VALUE));
        }
        DhcpScan scan = new DhcpScan(123, true, "e".repeat(256), true, servers);
        byte[] encoded = DhcpProbe.encode(scan);
        assertTrue(encoded.length <= HelperProtocol.MAX_RESPONSE_PAYLOAD);
        assertEquals(scan, DhcpProbe.decode(encoded));
    }

    @Test
    void malformedForeignOrFragmentedPacketsAreRejectedWithoutThrowing() {
        byte[] valid = reply(5, "192.168.50.1", "", "255.255.255.0", "192.168.50.1",
                List.of("1.1.1.1"), 0, false);
        for (int len = 0; len < valid.length; len++) {
            int bounded = len;
            assertDoesNotThrow(() -> DhcpProbe.parse(valid, bounded, XID, MAC_BYTES, ip(LOCAL), false));
        }

        byte[] fragment = valid.clone();
        fragment[6] = 0x20;
        assertNull(DhcpProbe.parse(fragment, fragment.length, XID, MAC_BYTES, ip(LOCAL), false));

        byte[] foreignDestination = valid.clone();
        foreignDestination[19] = 21;
        assertNull(DhcpProbe.parse(foreignDestination, foreignDestination.length, XID, MAC_BYTES, ip(LOCAL), false));

        byte[] badChecksum = valid.clone();
        badChecksum[badChecksum.length - 1] ^= 1;
        assertNull(DhcpProbe.parse(badChecksum, badChecksum.length, XID, MAC_BYTES, ip(LOCAL), false));

        byte[] wrongXid = valid.clone();
        wrongXid[32] ^= 1;
        wrongXid[26] = wrongXid[27] = 0;
        assertNull(DhcpProbe.parse(wrongXid, wrongXid.length, XID, MAC_BYTES, ip(LOCAL), false));

        byte[] wrongMac = valid.clone();
        wrongMac[56] ^= 1;
        wrongMac[26] = wrongMac[27] = 0;
        assertNull(DhcpProbe.parse(wrongMac, wrongMac.length, XID, MAC_BYTES, ip(LOCAL), false));

        byte[] malformedOption = valid.clone();
        malformedOption[269] = (byte) 250;
        malformedOption[26] = malformedOption[27] = 0;
        assertNull(DhcpProbe.parse(malformedOption, malformedOption.length, XID, MAC_BYTES, ip(LOCAL), false));
    }

    private static byte[] reply(int type, String server, String offered, String mask, String gateway,
                                List<String> dns, long lease, boolean overload) {
        byte[] dhcp = new byte[420];
        dhcp[0] = 2;
        dhcp[1] = 1;
        dhcp[2] = 6;
        put32(dhcp, 4, XID);
        if (type == 5) System.arraycopy(ip(LOCAL), 0, dhcp, 12, 4);
        if (!offered.isBlank()) System.arraycopy(ip(offered), 0, dhcp, 16, 4);
        System.arraycopy(MAC_BYTES, 0, dhcp, 28, MAC_BYTES.length);
        dhcp[236] = 99;
        dhcp[237] = (byte) 130;
        dhcp[238] = 83;
        dhcp[239] = 99;

        ByteArrayOutputStream options = new ByteArrayOutputStream();
        option(options, 53, new byte[]{(byte) type});
        option(options, 54, ip(server));
        option(options, 15, "lan".getBytes(StandardCharsets.US_ASCII));
        option(options, 119, new byte[]{3, 'l', 'a', 'n', 0});
        option(options, 121, new byte[]{0, (byte) 192, (byte) 168, 50, 1});
        option(options, 252, "http://wpad/".getBytes(StandardCharsets.US_ASCII));
        if (!mask.isBlank()) option(options, 1, ip(mask));
        if (!gateway.isBlank()) option(options, 3, ip(gateway));
        if (!dns.isEmpty()) {
            ByteArrayOutputStream addresses = new ByteArrayOutputStream();
            for (String value: dns) addresses.writeBytes(ip(value));
            option(options, 6, addresses.toByteArray());
        }
        if (lease > 0) {
            byte[] value = new byte[4];
            put32(value, 0, (int) lease);
            option(options, 51, value);
        }
        if (overload) {
            option(options, 52, new byte[]{1});
            int f = 108;
            dhcp[f++] = 6;
            dhcp[f++] = 4;
            byte[] overloadedDns = ip("4.4.4.4");
            System.arraycopy(overloadedDns, 0, dhcp, f, overloadedDns.length);
            dhcp[f + overloadedDns.length] = (byte) 255;
        }
        options.write(255);
        byte[] encoded = options.toByteArray();
        System.arraycopy(encoded, 0, dhcp, 240, encoded.length);

        byte[] udp = new byte[8 + dhcp.length];
        put16(udp, 0, 67);
        put16(udp, 2, 68);
        put16(udp, 4, udp.length);
        System.arraycopy(dhcp, 0, udp, 8, dhcp.length);
        byte[] source = ip(server), destination = ip(LOCAL);
        put16(udp, 6, DhcpProbe.checksum(source, destination, udp, 0, udp.length));

        byte[] packet = new byte[20 + udp.length];
        packet[0] = 0x45;
        put16(packet, 2, packet.length);
        packet[8] = 64;
        packet[9] = 17;
        System.arraycopy(source, 0, packet, 12, 4);
        System.arraycopy(destination, 0, packet, 16, 4);
        System.arraycopy(udp, 0, packet, 20, udp.length);
        return packet;
    }

    private static void option(ByteArrayOutputStream out, int code, byte[] value) {
        out.write(code);
        out.write(value.length);
        out.writeBytes(value);
    }

    private static byte[] ip(String value) {
        String[] parts = value.split("\\.");
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) out[i] = (byte) Integer.parseInt(parts[i]);
        return out;
    }

    private static String address(byte[] bytes, int off) {
        return (bytes[off] & 0xFF) + "." + (bytes[off + 1] & 0xFF) + "."
                + (bytes[off + 2] & 0xFF) + "." + (bytes[off + 3] & 0xFF);
    }

    private static int u16(byte[] bytes, int off) {
        return ((bytes[off] & 0xFF) << 8) | (bytes[off + 1] & 0xFF);
    }

    private static int i32(byte[] bytes, int off) {
        return ((bytes[off] & 0xFF) << 24) | ((bytes[off + 1] & 0xFF) << 16)
                | ((bytes[off + 2] & 0xFF) << 8) | (bytes[off + 3] & 0xFF);
    }

    private static void put16(byte[] bytes, int off, int value) {
        bytes[off] = (byte) (value >>> 8);
        bytes[off + 1] = (byte) value;
    }

    private static void put32(byte[] bytes, int off, int value) {
        bytes[off] = (byte) (value >>> 24);
        bytes[off + 1] = (byte) (value >>> 16);
        bytes[off + 2] = (byte) (value >>> 8);
        bytes[off + 3] = (byte) value;
    }
}
