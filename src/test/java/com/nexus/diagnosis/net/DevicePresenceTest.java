package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class DevicePresenceTest {
    private record Host(String ip, String mac) {}
    private static final String MAC = "02:11:22:33:44:55";

    @Test
    void isolatedMissesDoNotDisconnectAndReturnResetsTheCounter() {
        DevicePresence presence = new DevicePresence();
        List<Host> host = List.of(new Host("192.168.1.2", MAC));
        presence.update(host, Host::ip, Host::mac, 1);
        presence.update(List.<Host>of(), Host::ip, Host::mac, 2);
        presence.update(List.<Host>of(), Host::ip, Host::mac, 3);
        assertTrue(presence.online("192.168.1.2"));
        presence.update(host, Host::ip, Host::mac, 4);
        presence.update(List.<Host>of(), Host::ip, Host::mac, 5);
        assertTrue(presence.online("192.168.1.2"));
        presence.update(List.<Host>of(), Host::ip, Host::mac, 6);
        presence.update(List.<Host>of(), Host::ip, Host::mac, 7);
        assertFalse(presence.online("192.168.1.2"));
        assertTrue(presence.retained("192.168.1.2"));
        presence.update(List.<Host>of(), Host::ip, Host::mac, 7 + 30 * 60_000L);
        assertFalse(presence.retained("192.168.1.2"));
    }

    @Test
    void macMovesOnlyWhenOldIpIsAbsentAndBothSidesAreUnambiguous() {
        DevicePresence presence = new DevicePresence();
        Host old = new Host("192.168.1.2", MAC), moved = new Host("192.168.1.3", MAC.toLowerCase());
        presence.update(List.of(old), Host::ip, Host::mac, 1);
        assertEquals(Map.of(old.ip(), moved.ip()), presence.update(List.of(moved), Host::ip, Host::mac, 2));
        assertFalse(presence.retained(old.ip()));
        assertTrue(presence.online(moved.ip()));
        assertTrue(presence.update(List.of(old, moved), Host::ip, Host::mac, 3).isEmpty());
        assertTrue(presence.online(old.ip()));
        assertTrue(presence.online(moved.ip()));
    }

    @Test
    void missingAndInvalidMacsCannotMergeUnrelatedDevices() {
        for (String mac: new String[]{"", "—", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF", "01:11:22:33:44:55"}) {
            DevicePresence presence = new DevicePresence();
            presence.update(List.of(new Host("192.168.1.2", mac)), Host::ip, Host::mac, 1);
            assertTrue(presence.update(List.of(new Host("192.168.1.3", mac)), Host::ip, Host::mac, 2).isEmpty());
            assertTrue(presence.retained("192.168.1.2"));
            assertTrue(presence.retained("192.168.1.3"));
        }
    }
}
