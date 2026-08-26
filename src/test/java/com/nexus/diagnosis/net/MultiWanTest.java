package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MultiWanTest {
    @Test
    void candidatesUseOnlyPhysicalAdaptersWithIpv4DefaultRoutes() {
        IphlpAdapter ethernet = adapter(7, 6, "192.168.1.20", "192.168.1.1");
        IphlpAdapter wifi = adapter(8, 71, "10.0.0.20", "10.0.0.1");
        IphlpAdapter tunnel = adapter(9, 131, "172.16.0.20", "172.16.0.1");
        List<IphlpRoute> routes = List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 7, 10, false),
                new IphlpRoute("0.0.0.0", 0, "10.0.0.1", 8, 20, false),
                new IphlpRoute("0.0.0.0", 0, "172.16.0.1", 9, 1, false));

        List<MultiWan.Candidate> found = MultiWan.candidates(List.of(ethernet, wifi, tunnel), routes);

        assertEquals(List.of("192.168.1.20", "10.0.0.20"), found.stream().map(MultiWan.Candidate::localIp).toList());
    }

    @Test
    void oneMultihomedNicProducesOneWanCandidate() {
        IphlpAdapter ethernet = adapter(7, 6, "192.168.1.1",
                List.of("192.168.1.20", "169.254.8.2", "100.64.1.20"));
        List<IphlpRoute> routes = List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 7, 10, false));

        List<MultiWan.Candidate> found = MultiWan.candidates(List.of(ethernet), routes);

        assertEquals(1, found.size());
        assertEquals("192.168.1.20", found.getFirst().localIp());
    }

    @Test
    void duplicatePublicIpIsOneExit() {
        List<MultiWan.Exit> exits = MultiWan.deduplicate(List.of(
                new MultiWan.Exit("Ethernet", 7, "192.168.1.20", "192.168.1.1", "203.0.113.10", "", null),
                new MultiWan.Exit("Wi-Fi", 8, "10.0.0.20", "10.0.0.1", "203.0.113.10", "", null),
                new MultiWan.Exit("WAN", 9, "172.16.0.20", "172.16.0.1", "198.51.100.10", "", null)));
        MultiWan.Result result = new MultiWan.Result(exits, true);

        assertEquals(2, exits.size());
        assertEquals(2, result.detectedCount());
        assertTrue(result.multiWan());
    }

    @Test
    void inconclusiveMeasurementNeverReportsMultiWan() {
        MultiWan.Result result = new MultiWan.Result(List.of(
                new MultiWan.Exit("Ethernet", 7, "192.168.1.20", "192.168.1.1", "203.0.113.10", "", null),
                new MultiWan.Exit("Wi-Fi", 8, "10.0.0.20", "10.0.0.1", "", "", null)), false);

        assertEquals(0, result.detectedCount());
        assertFalse(result.multiWan());
    }

    @Test
    void twoPublicIpsOnOneInterfaceStillCountAsOneWan() {
        MultiWan.Result result = new MultiWan.Result(List.of(
                new MultiWan.Exit("Ethernet", 7, "192.168.1.20", "192.168.1.1", "203.0.113.10", "", null),
                new MultiWan.Exit("Ethernet", 7, "192.168.1.21", "192.168.1.1", "198.51.100.10", "", null)), true);

        assertEquals(1, result.detectedCount());
        assertFalse(result.multiWan());
    }

    @Test
    void parsesXorMappedIpv4Address() {
        byte[] transaction = new byte[]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
        ByteBuffer packet = ByteBuffer.allocate(32).order(ByteOrder.BIG_ENDIAN);
        packet.putShort((short) 0x0101).putShort((short) 12).putInt(0x2112A442).put(transaction);
        packet.putShort((short) 0x0020).putShort((short) 8).put((byte) 0).put((byte) 1);
        packet.putShort((short) (40000 ^ (0x2112A442 >>> 16)));
        packet.putInt(0xCB00710A ^ 0x2112A442);

        assertEquals("203.0.113.10", MultiWan.parseMappedAddress(packet.array(), transaction));
    }

    private static IphlpAdapter adapter(int ifIndex, int ifType, String ip, String gateway) {
        return adapter(ifIndex, ifType, gateway, List.of(ip));
    }

    private static IphlpAdapter adapter(int ifIndex, int ifType, String gateway, List<String> ips) {
        return new IphlpAdapter("NIC " + ifIndex, "NIC " + ifIndex, "AA:BB:CC:DD:EE:FF",
                "{" + ifIndex + "}", ifIndex, ifIndex, 1500, ifType, 1, 1_000_000_000L,
                1_000_000_000L, 10, 10, ips.stream()
                .map(ip -> new IphlpUnicast(ip, 24, 4, 0, 0)).toList(), List.of(),
                List.of(), List.of(), gateway, "", true, gateway, "");
    }
}
