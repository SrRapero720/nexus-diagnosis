package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
import com.nexus.diagnosis.win.InterfaceDatagram;
import com.nexus.diagnosis.win.Iphlp;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class LanActionsTest {
    @Test
    void selectedVpnDoesNotResolveAnOverlappingDeviceThroughEthernet() {
        var ethernet = nic(22, AdapterFacts.Category.ETHERNET, "192.168.0.103", 24);
        var vpn = nic(59, AdapterFacts.Category.TUNNEL, "192.168.0.75", 32);
        var snapshot = new AdapterFacts.Snapshot(List.of(ethernet, vpn), ethernet, List.of(
                new IphlpRoute("192.168.0.0", 24, "0.0.0.0", 22, 256, false),
                new IphlpRoute("0.0.0.0", 0, "0.0.0.0", 59, 1, false)));
        var route = LanActions.wakeRoute(snapshot, 59, "192.168.0.67", List.of("192.168.0.0/24"));
        assertEquals(59, route.ifIndex());
        assertEquals("192.168.0.75", route.source());
        assertEquals(List.of("192.168.0.67", "192.168.0.255"), route.targets());
        assertEquals("192.168.0.103", LanActions.wakeRoute(snapshot, 22, "192.168.0.67", List.of()).source());
        assertThrows(IllegalArgumentException.class, () -> LanActions.wakeRoute(snapshot, 88, "192.168.0.67", List.of()));
    }

    @Test
    void remoteNetworksWithoutAMaskUseUnicastAndKnownNetworksUseTheirRealPrefix() {
        var ethernet = nic(22, AdapterFacts.Category.ETHERNET, "192.168.0.103", 24);
        var wifi = nic(20, AdapterFacts.Category.WIFI, "10.5.0.2", 16);
        var snapshot = new AdapterFacts.Snapshot(List.of(ethernet, wifi), ethernet, List.of(
                new IphlpRoute("0.0.0.0", 0, "192.168.0.1", 22, 1, false),
                new IphlpRoute("172.16.4.0", 24, "192.168.0.1", 22, 1, false)));
        assertEquals(List.of("10.5.4.20", "10.5.255.255"), LanActions.wakeRoute(snapshot, 20, "10.5.4.20", List.of()).targets());
        assertEquals(List.of("172.16.4.20", "172.16.4.255"), LanActions.wakeRoute(snapshot, 22, "172.16.4.20", List.of()).targets());
        assertEquals(List.of("192.168.50.20"), LanActions.wakeRoute(snapshot, 22, "192.168.50.20", List.of()).targets());
        assertEquals(List.of("203.0.113.20"), LanActions.wakeRoute(snapshot, 22, "203.0.113.20", List.of()).targets());
        var publicLan = nic(25, AdapterFacts.Category.ETHERNET, "203.0.113.2", 24);
        assertEquals(List.of("203.0.113.20", "203.0.113.255"), LanActions.wakeRoute(
                new AdapterFacts.Snapshot(List.of(publicLan), publicLan, List.of()), 25, "203.0.113.20", List.of()).targets());
        assertThrows(IllegalArgumentException.class, () -> LanActions.wakeRoute(snapshot, 22, "0.0.0.0", List.of()));
        assertThrows(IllegalArgumentException.class, () -> LanActions.wakeRoute(snapshot, 22, "224.0.0.1", List.of()));
        for (int prefix: new int[]{31, 32}) {
            var point = nic(59, AdapterFacts.Category.TUNNEL, "192.168.0.74", prefix);
            var isolated = new AdapterFacts.Snapshot(List.of(point), point, List.of());
            assertEquals(List.of("192.168.0.75"), LanActions.wakeRoute(isolated, 59, "192.168.0.75", List.of()).targets());
        }
    }

    @Test
    void wakePacketKeepsTheSelectedSourceAndTriesBroadcastAfterUnicastFailure() {
        var route = new LanActions.WakeRoute(59, "192.168.0.75", List.of("192.168.0.67", "192.168.0.255"));
        List<String> targets = new ArrayList<>();
        var result = LanActions.wakeOnLan("aa-bb-cc-dd-ee-ff", route, (index, source, target, packet, broadcast) -> {
            assertEquals(59, index);
            assertEquals("192.168.0.75", source.getHostAddress());
            assertEquals(102, packet.length);
            assertArrayEquals(new byte[]{-1, -1, -1, -1, -1, -1}, Arrays.copyOf(packet, 6));
            for (int offset = 6; offset < packet.length; offset += 6)
                assertArrayEquals(new byte[]{(byte) 0xAA, (byte) 0xBB, (byte) 0xCC, (byte) 0xDD, (byte) 0xEE, (byte) 0xFF},
                        Arrays.copyOfRange(packet, offset, offset + 6));
            targets.add(target.getHostAddress());
            assertEquals(targets.size() > 1, broadcast);
            if (!broadcast) throw new IOException("test route failure");
        });
        assertEquals(route.targets(), targets);
        assertTrue(result.sent());
        assertTrue(result.reason().contains("192.168.0.255:9"));
        assertTrue(result.reason().contains("test route failure"));
        assertFalse(LanActions.wakeOnLan("AA:BB:CC:DD:EE:FF", route, (i, s, t, p, b) -> { throw new IOException("blocked"); }).sent());
    }

    @Test
    void nativeDatagramsDeliverTheMagicPacketAndAllowBroadcastOptIn() throws Exception {
        int index = Iphlp.adapters().stream().filter(adapter -> adapter.ifType() == 24).findFirst().orElseThrow().ifIndex();
        InetAddress local = InetAddress.ofLiteral("127.0.0.1");
        try (DatagramSocket receiver = new DatagramSocket(new InetSocketAddress(local, 0))) {
            receiver.setSoTimeout(2000);
            var route = new LanActions.WakeRoute(index, local.getHostAddress(), List.of("127.0.0.1", "127.0.0.2"));
            var result = LanActions.wakeOnLan("02:11:22:33:44:55", route, (selected, source, target, packet, broadcast) -> {
                try (InterfaceDatagram socket = new InterfaceDatagram(selected, source,
                        new InetSocketAddress(local, receiver.getLocalPort()), broadcast)) { socket.send(packet); }
            });
            assertTrue(result.sent(), result.reason());
            for (int count = 0; count < 2; count++) {
                DatagramPacket packet = new DatagramPacket(new byte[256], 256);
                receiver.receive(packet);
                assertEquals(local, packet.getAddress());
                assertEquals(102, packet.getLength());
                assertEquals(2, packet.getData()[6]);
            }
        }
    }

    @Test
    void missingAndNonUnicastMacsCannotSendButCommonFormatsAreAccepted() {
        for (String mac: List.of("not-a-mac", "", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF", "01:00:5E:00:00:01")) {
            assertNull(LanActions.normalizeMac(mac));
            var result = LanActions.wakeOnLan(mac, null, (i, s, t, p, b) -> fail("Invalid MAC must not send"));
            assertFalse(result.sent());
            assertEquals("MAC inválida", result.reason());
        }
        for (String mac: List.of("aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "aabbccddeeff"))
            assertEquals("AA:BB:CC:DD:EE:FF", LanActions.normalizeMac(mac));
    }

    private static AdapterFacts.Nic nic(int index, AdapterFacts.Category category, String ip, int prefix) {
        return new AdapterFacts.Nic("NIC " + index, "", "", "nic-" + index, category,
                true, category == AdapterFacts.Category.TUNNEL ? 23 : 6, index, index, 1000, 1000, 1500, 1500, 10, 10,
                false, "", "", List.of(new IphlpUnicast(ip, prefix, 4, 0, 0)), List.of(), List.of(), List.of(),
                "0.0.0.0", "", false, false);
    }
}
