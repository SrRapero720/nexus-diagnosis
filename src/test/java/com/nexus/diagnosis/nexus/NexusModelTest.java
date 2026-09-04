package com.nexus.diagnosis.nexus;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NexusModelTest {

    @Test
    void deviceKeepsIdentityAndMutatesProperties() {
        Device device = new Device(7);
        Device same = device;

        device.update("pc-01", "Desk", "192.168.40.12", "AA:BB:CC:DD:EE:FF", true, true, true,
                "router-01", "IP preparada", "IP anterior", 1234L);

        assertSame(same, device, "refresh must preserve the bound instance");
        assertEquals("pc-01", device.host());
        assertEquals("Desk", device.assignedName());
        assertEquals("192.168.40.12", device.ipv4());
        assertEquals("AA:BB:CC:DD:EE:FF", device.mac());
        assertTrue(device.online());
        assertTrue(device.nexus());
        assertTrue(device.hasHelper());
        assertFalse(device.temporaryIpv6());
        device.temporaryIpv6(true);
        assertTrue(device.temporaryIpv6());
        assertEquals("router-01", device.orchestratorHost());
        assertEquals("IP preparada", device.stagedSummary());
        assertEquals("IP anterior", device.appliedSummary());
        assertEquals(1234L, device.lastSeen());
    }

    @Test
    void technicianRenameSurvivesRefresh() {
        Device device = new Device(8);
        device.update("pc", "Suggested", "", "", true, false, false, "", "", "", 1);
        device.assignedName("Technician name");

        device.update("pc-renamed", "Remote name", "", "", true, true, false, "", "", "", 2);

        assertEquals("Technician name", device.assignedName());
        assertEquals("pc-renamed", device.host());
    }

    @Test
    void deviceEqualityUsesOnlySid() {
        Device first = new Device(11);
        Device sameSid = new Device(11);
        Device different = new Device(12);
        sameSid.update("other", "", "", "", false, false, false, "", "", "", 0);

        assertEquals(first, sameSid);
        assertEquals(first.hashCode(), sameSid.hashCode());
        assertNotEquals(first, different);
        assertThrows(IllegalArgumentException.class, () -> new Device(0));
    }

    @Test
    void groupBuildsTheInclusiveIpv4Range() {
        Group group = new Group("Office", "192.168.50", 10, 12);

        assertEquals(3, group.slots().size());
        assertEquals("192.168.50.10", group.slots().getFirst().ipv4());
        assertEquals("192.168.50.12", group.slots().getLast().ipv4());
        assertSame(group.slots().get(1), group.findByIpv4("192.168.50.11"));
        assertNull(group.findByIpv4("192.168.50.13"));
    }

    @Test
    void slotDerivesIpv6FromItsHostOctet() {
        Slot slot = new Group("Office", "10.0.0", 10, 10).slots().getFirst();

        assertEquals("fe80::a", slot.linkLocal());
        assertEquals("2001:db8:40::a", slot.gua("2001:db8:40::/64"));
        assertEquals("2001:db8:40::a", slot.gua("2001:db8:40:/64"));
        assertEquals("2001:db8:40::a", slot.gua("2001:db8:40/64"));
    }

    @Test
    void assignMovesAndSwapsInsideAndAcrossGroups() {
        Group first = new Group("First", "192.168.1", 10, 12);
        Group second = new Group("Second", "192.168.2", 20, 21);
        Device a = new Device(21);
        Device b = new Device(22);
        Slot firstSlot = first.slots().getFirst();
        Slot nextSlot = first.slots().get(1);
        Slot secondSlot = second.slots().getFirst();
        firstSlot.occupancy(Slot.Occupancy.FREE_NO_EVIDENCE);
        nextSlot.occupancy(Slot.Occupancy.FREE_NO_EVIDENCE);
        secondSlot.occupancy(Slot.Occupancy.FREE_NO_EVIDENCE);

        assertTrue(first.assign(a, firstSlot));
        assertTrue(first.assign(b, nextSlot));
        assertTrue(first.assign(a, nextSlot));
        assertSame(a, nextSlot.occupant());
        assertSame(b, firstSlot.occupant());

        assertTrue(second.assign(a, secondSlot));
        assertSame(a, secondSlot.occupant());
        assertNull(nextSlot.occupant());
        assertSame(secondSlot, a.slot());

        assertTrue(second.assign(b, secondSlot));
        assertSame(b, secondSlot.occupant());
        assertSame(a, firstSlot.occupant());
        assertSame(firstSlot, a.slot());
    }

    @Test
    void releaseClearsBothSides() {
        Group group = new Group("Office", "172.16.4", 30, 30);
        Device device = new Device(30);
        Slot slot = group.slots().getFirst();
        slot.occupancy(Slot.Occupancy.FREE_NO_EVIDENCE);
        group.assign(device, slot);

        assertTrue(group.release(device));
        assertNull(slot.occupant());
        assertNull(device.slot());
        assertFalse(group.release(device));
    }

    @Test
    void unverifiedAddressRejectsAssignment() {
        Group group = new Group("Office", "172.16.4", 30, 30);
        Device device = new Device(31);

        assertFalse(group.assign(device, group.slots().getFirst()));
        assertNull(device.slot());
    }

    @Test
    void externalOccupationRejectsAssignmentExceptForCurrentOccupant() {
        Group group = new Group("Office", "10.20.30", 40, 40);
        Slot slot = group.slots().getFirst();
        Device device = new Device(40);
        slot.occupancy(Slot.Occupancy.OCCUPIED);

        assertFalse(group.assign(device, slot));
        assertNull(slot.occupant());
        slot.occupancy(Slot.Occupancy.FREE_NO_EVIDENCE);
        assertTrue(group.assign(device, slot));
        slot.occupancy(Slot.Occupancy.OCCUPIED);
        assertTrue(group.assign(device, slot));
        assertSame(device, slot.occupant());
    }

    @Test
    void deviceMayClaimItsCurrentAddressButAnotherDeviceMayNot() {
        Group group = new Group("Office", "10.20.30", 40, 40);
        Slot slot = group.slots().getFirst();
        Device current = new Device(41), other = new Device(42);
        current.update("current", "current", slot.ipv4(), "AA:BB:CC:DD:EE:01", true, true, false, "", "", "", 1);
        other.update("other", "other", "10.20.30.41", "AA:BB:CC:DD:EE:02", true, true, false, "", "", "", 1);
        slot.observedMac("AA:BB:CC:DD:EE:01");
        slot.occupancy(Slot.Occupancy.OWN);

        assertFalse(group.assign(other, slot));
        assertTrue(group.assign(current, slot));
        assertSame(current, slot.occupant());
    }

    @Test
    void sameAddressWithForeignObservedMacIsRejected() {
        Group group = new Group("Office", "10.20.31", 40, 40);
        Slot slot = group.slots().getFirst();
        Device device = new Device(43);
        device.update("client", "client", slot.ipv4(), "AA:BB:CC:DD:EE:01", true, true, false, "", "", "", 1);
        slot.observedMac("AA:BB:CC:DD:EE:99");
        slot.occupancy(Slot.Occupancy.OCCUPIED);

        assertFalse(group.assign(device, slot));
        assertNull(slot.occupant());
    }

    @Test
    void invalidBasesAndRangesFailFast() {
        assertThrows(IllegalArgumentException.class, () -> new Group("Bad", "192.168", 1, 2));
        assertThrows(IllegalArgumentException.class, () -> new Group("Bad", "192.168.256", 1, 2));
        assertThrows(IllegalArgumentException.class, () -> new Group("Bad", "192.168.01", 1, 2));
        assertThrows(IllegalArgumentException.class, () -> new Group("Bad", "192.168.1", 0, 2));
        assertThrows(IllegalArgumentException.class, () -> new Group("Bad", "192.168.1", 3, 2));
        assertThrows(IllegalArgumentException.class, () -> new Group("Bad", "192.168.1", 1, 255));
    }

    @Test
    void slotListCannotChangeStructurally() {
        Group group = new Group("Office", "192.168.8", 1, 2);

        assertThrows(UnsupportedOperationException.class, () -> group.slots().clear());
        assertThrows(UnsupportedOperationException.class, () -> group.slots().add(group.slots().getFirst()));
    }
}
