package com.nexus.diagnosis.nexus;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.nexus.diagnosis.nexus.NexusProtocol.Type;
import com.nexus.diagnosis.nexus.NexusTransport.Delivery;
import com.nexus.diagnosis.net.NetConfig;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DispatchTest {
    @Test
    void buildsAutomaticAddressesAndWaitsForEveryAssignAck() {
        FakeSender sender = new FakeSender();
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "192.168.50", 20, 21);
        Device first = device(1, "desk-a", group.slots().getFirst());
        Device second = device(2, "desk-b", group.slots().getLast());

        assertTrue(dispatch.assign(List.of(first, second), List.of("1.1.1.1", "1.0.0.1"),
                List.of("2606:4700:4700::1111"), "192.168.50.1", "2001:db8:50::/64", false));
        assertEquals(2, sender.assigned.size());
        Assignment assignment = sender.assigned.getFirst();
        assertEquals(24, assignment.prefixLength());
        assertEquals("192.168.50.20", assignment.ipv4());
        assertEquals("fe80::14", assignment.ipv6LinkLocal());
        assertEquals("2001:db8:50::14", assignment.ipv6Global());
        assertEquals(64, assignment.ipv6PrefixLength());
        assertFalse(assignment.temporaryIpv6());
        assertFalse(dispatch.apply());

        dispatch.delivered(delivery(assignment, Type.ASSIGN, true));
        assertEquals(Dispatch.State.ASSIGNING, dispatch.status().state());
        dispatch.delivered(delivery(sender.assigned.getLast(), Type.ASSIGN, true));
        assertEquals(Dispatch.State.READY, dispatch.status().state());
        assertTrue(dispatch.apply());
        assertEquals(2, sender.applied.size());
    }

    @Test
    void temporaryIpv6UsesRandomHostBitsInsideTheDelegatedPrefix() {
        FakeSender sender = new FakeSender();
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "192.168.50", 20, 21);
        Device first = device(101, "desk-a", group.slots().getFirst());
        Device second = device(102, "desk-b", group.slots().getLast());

        assertTrue(dispatch.assign(List.of(first, second), List.of(), List.of(), "192.168.50.1",
                "2001:db8:50::/64", true));

        Assignment a = sender.assigned.getFirst(), b = sender.assigned.getLast();
        assertTrue(a.temporaryIpv6());
        assertEquals(64, a.ipv6PrefixLength());
        assertFalse(a.ipv6Global().equals(b.ipv6Global()));
        assertTrue(NetConfig.sameIpv6Prefix(a.ipv6Global(), "2001:db8:50::", 64));
        assertTrue(NetConfig.sameIpv6Prefix(b.ipv6Global(), "2001:db8:50::", 64));
        assertFalse(Dispatch.temporaryGua("2001:db8:50::/64", new Random(7))
                .equals(Dispatch.temporaryGua("2001:db8:50::/64", new Random(8))));
        String partial = Dispatch.temporaryGua("2806:2f0:71c0:f527:77ff:ffff:ffff:ffff/73", new Random(9));
        assertTrue(NetConfig.sameIpv6Prefix(partial, "2806:2f0:71c0:f527:7780::", 73));
    }

    @Test
    void individualTemporaryIpv6ProducesAMixedBatchUnlessGlobalIsEnabled() {
        FakeSender sender = new FakeSender();
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "192.168.60", 20, 21);
        Device stable = device(111, "desk-a", group.slots().getFirst());
        Device temporary = device(112, "desk-b", group.slots().getLast());
        temporary.temporaryIpv6(true);

        assertTrue(dispatch.assign(List.of(stable, temporary), List.of(), List.of(), "192.168.60.1",
                "2001:db8:60::/64", false));

        assertFalse(sender.assigned.getFirst().temporaryIpv6());
        assertTrue(sender.assigned.getLast().temporaryIpv6());
        assertEquals("2001:db8:60::14", sender.assigned.getFirst().ipv6Global());
        assertFalse("2001:db8:60::15".equals(sender.assigned.getLast().ipv6Global()));

        FakeSender globalSender = new FakeSender();
        Dispatch global = new Dispatch(globalSender, null);
        assertTrue(global.assign(List.of(stable, temporary), List.of(), List.of(), "192.168.60.1",
                "2001:db8:60::/64", true));
        assertTrue(globalSender.assigned.stream().allMatch(Assignment::temporaryIpv6));
    }

    @Test
    void applyFinishesOnlyAfterTheClientConfirmsTheRealWrite() {
        FakeSender sender = new FakeSender();
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "10.0.0", 8, 8);
        Device device = device(9, "client", group.slots().getFirst());
        dispatch.assign(List.of(device), List.of(), List.of(), "10.0.0.1", "", false);
        Assignment assignment = sender.assigned.getFirst();
        dispatch.delivered(delivery(assignment, Type.ASSIGN, true));
        dispatch.apply();

        dispatch.delivered(delivery(assignment, Type.APPLY, true));

        assertEquals(Dispatch.State.APPLIED, dispatch.status().state());
        assertTrue(dispatch.status().detail().contains("aplicada"));
        assertTrue(dispatch.revert(device.sid()));
        assertEquals(1, sender.reverted.size());
        dispatch.delivered(delivery(assignment, Type.REVERT, true));
        assertEquals(Dispatch.State.READY, dispatch.status().state());
    }

    @Test
    void appliedBatchMustBeRevertedBeforeAReplacementIsAssigned() {
        FakeSender sender = new FakeSender();
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "10.0.0", 8, 8);
        Device device = device(10, "client", group.slots().getFirst());
        assertTrue(dispatch.assign(List.of(device), List.of(), List.of(), "10.0.0.1", "2001:db8::/64", true));
        Assignment assignment = sender.assigned.getFirst();
        dispatch.delivered(delivery(assignment, Type.ASSIGN, true));
        assertTrue(dispatch.apply());
        dispatch.delivered(delivery(assignment, Type.APPLY, true));

        assertFalse(dispatch.canAssign());
        assertFalse(dispatch.assign(List.of(device), List.of(), List.of(), "10.0.0.1", "2001:db8::/64", true));
        assertEquals(1, sender.assigned.size());
    }

    @Test
    void failedSendOrAckAbortsTheBarrier() {
        FakeSender sender = new FakeSender();
        sender.assignOk = false;
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "172.16.2", 5, 5);
        Device device = device(15, "client", group.slots().getFirst());

        assertFalse(dispatch.assign(List.of(device), List.of(), List.of(), "172.16.2.1", "", false));
        assertEquals(Dispatch.State.FAILED, dispatch.status().state());
        assertFalse(dispatch.apply());
    }

    @Test
    void partialMultiClientApplyAutomaticallyRevertsEverySuccessfulClient() {
        FakeSender sender = new FakeSender();
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "192.168.60", 20, 21);
        Device first = device(31, "first", group.slots().getFirst());
        Device second = device(32, "second", group.slots().getLast());
        dispatch.assign(List.of(first, second), List.of(), List.of(), "192.168.60.1", "", false);
        Assignment a = sender.assigned.getFirst(), b = sender.assigned.getLast();
        dispatch.delivered(delivery(a, Type.ASSIGN, true));
        dispatch.delivered(delivery(b, Type.ASSIGN, true));
        assertTrue(dispatch.apply());

        dispatch.delivered(delivery(a, Type.APPLY, true));
        dispatch.delivered(delivery(b, Type.APPLY, false));
        assertEquals(Dispatch.State.REVERTING, dispatch.status().state());
        assertEquals(List.of(a.id()), sender.reverted);

        dispatch.delivered(delivery(a, Type.REVERT, true));
        assertEquals(Dispatch.State.FAILED, dispatch.status().state());
        assertTrue(dispatch.status().detail().contains("cambios revertidos"));
        assertFalse(dispatch.canRevert(a.deviceSid()));
    }

    @Test
    void applySendFailureStillRevertsALateAckFromAnEarlierClient() {
        FakeSender sender = new FakeSender();
        sender.failApplyAt = 2;
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "192.168.70", 20, 21);
        Device first = device(41, "first", group.slots().getFirst());
        Device second = device(42, "second", group.slots().getLast());
        dispatch.assign(List.of(first, second), List.of(), List.of(), "192.168.70.1", "", false);
        Assignment a = sender.assigned.getFirst(), b = sender.assigned.getLast();
        dispatch.delivered(delivery(a, Type.ASSIGN, true));
        dispatch.delivered(delivery(b, Type.ASSIGN, true));

        assertFalse(dispatch.apply());
        assertEquals(Dispatch.State.REVERTING, dispatch.status().state());
        dispatch.delivered(delivery(a, Type.APPLY, true));
        assertEquals(List.of(a.id()), sender.reverted);
        dispatch.delivered(delivery(a, Type.REVERT, true));
        assertEquals(Dispatch.State.FAILED, dispatch.status().state());
    }

    @Test
    void failedRevertSendCanBeRetriedManually() {
        FakeSender sender = new FakeSender();
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "10.20.30", 9, 9);
        Device device = device(51, "client", group.slots().getFirst());
        dispatch.assign(List.of(device), List.of(), List.of(), "10.20.30.1", "", false);
        Assignment assignment = sender.assigned.getFirst();
        dispatch.delivered(delivery(assignment, Type.ASSIGN, true));
        dispatch.apply();
        dispatch.delivered(delivery(assignment, Type.APPLY, true));

        sender.revertOk = false;
        assertFalse(dispatch.revert(device.sid()));
        assertTrue(dispatch.canRevert(device.sid()), "un envío fallido no debe bloquear el reintento");
    }

    @Test
    void acceptsEightDnsInOneFamilyAndRejectsMoreThanEightCombined() {
        FakeSender acceptedSender = new FakeSender();
        Dispatch accepted = new Dispatch(acceptedSender, null);
        Group group = new Group("Office", "192.168.1", 10, 10);
        Device device = device(20, "client", group.slots().getFirst());
        List<String> eightV4 = List.of("1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222",
                "64.6.64.6", "94.140.14.14", "4.2.2.1", "76.76.2.0");

        assertTrue(accepted.assign(List.of(device), eightV4, List.of(), "192.168.1.1", "", false));
        assertEquals(eightV4, acceptedSender.assigned.getFirst().dnsV4());

        FakeSender sixSender = new FakeSender();
        Dispatch six = new Dispatch(sixSender, null);
        assertTrue(six.assign(List.of(device), eightV4.subList(0, 4),
                List.of("2606:4700:4700::1111", "2001:4860:4860::8888"), "192.168.1.1", "", false));
        assertEquals(4, sixSender.assigned.getFirst().dnsV4().size());
        assertEquals(2, sixSender.assigned.getFirst().dnsV6().size());

        Dispatch rejected = new Dispatch(new FakeSender(), null);
        assertThrows(IllegalArgumentException.class, () -> rejected.assign(List.of(device), eightV4,
                List.of("2606:4700:4700::1111"), "192.168.1.1", "", false));
    }

    @Test
    void rejectsWrongFamilyDns() {
        Dispatch dispatch = new Dispatch(new FakeSender(), null);
        Group group = new Group("Office", "192.168.1", 10, 10);
        Device device = device(20, "client", group.slots().getFirst());

        assertThrows(IllegalArgumentException.class, () -> dispatch.assign(List.of(device),
                List.of("2001:4860:4860::8888"), List.of(), "192.168.1.1", "", false));
    }

    @Test
    void rejectsExternallyOccupiedAndDuplicateAddressesBeforeSending() {
        FakeSender sender = new FakeSender();
        Dispatch dispatch = new Dispatch(sender, null);
        Group occupiedGroup = new Group("Occupied", "192.168.80", 20, 20);
        Device occupied = device(61, "occupied", occupiedGroup.slots().getFirst());
        occupied.slot().observedMac("AA:BB:CC:DD:EE:99");
        occupied.slot().occupancy(Slot.Occupancy.OCCUPIED);

        assertThrows(IllegalArgumentException.class, () -> dispatch.assign(List.of(occupied), List.of(), List.of(),
                "192.168.80.1", "", false));
        assertTrue(sender.assigned.isEmpty());

        occupied.slot().occupancy(Slot.Occupancy.UNKNOWN);
        assertThrows(IllegalArgumentException.class, () -> dispatch.assign(List.of(occupied), List.of(), List.of(),
                "192.168.80.1", "", false));
        assertTrue(sender.assigned.isEmpty());

        Group first = new Group("First", "192.168.81", 20, 20);
        Group second = new Group("Second", "192.168.81", 20, 20);
        Device a = device(62, "a", first.slots().getFirst());
        Device b = device(63, "b", second.slots().getFirst());
        assertThrows(IllegalArgumentException.class, () -> dispatch.assign(List.of(a, b), List.of(), List.of(),
                "192.168.81.1", "", false));
        assertTrue(sender.assigned.isEmpty());
    }

    @Test
    void rejectsTheGatewayEvenIfAStaleScanMarkedItFree() {
        FakeSender sender = new FakeSender();
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Gateway", "192.168.90", 1, 1);
        Device device = device(71, "client", group.slots().getFirst());

        assertThrows(IllegalArgumentException.class, () -> dispatch.assign(List.of(device), List.of(), List.of(),
                "192.168.90.1", "", false));
        assertTrue(sender.assigned.isEmpty());
    }

    private static Device device(long sid, String host, Slot slot) {
        Device device = new Device(sid);
        device.update(host, host, "192.168.1.2", "00:11:22:33:44:55", true, true, true, "", "", "", 1);
        slot.occupancy(Slot.Occupancy.FREE_NO_EVIDENCE);
        slot.group().assign(device, slot);
        return device;
    }

    private static Delivery delivery(Assignment assignment, Type type, boolean ok) {
        return new Delivery(assignment.deviceSid(), type, assignment.id(), ok, ok ? "ok" : "failed");
    }

    private static final class FakeSender implements Dispatch.Sender {
        final List<Assignment> assigned = new ArrayList<>();
        final List<UUID> applied = new ArrayList<>();
        final List<UUID> reverted = new ArrayList<>();
        boolean assignOk = true, applyOk = true, revertOk = true;
        int applyCalls, failApplyAt = -1;

        @Override public boolean assign(Assignment assignment) {
            assigned.add(assignment);
            return assignOk;
        }

        @Override public boolean apply(long sid, UUID applyId) {
            applied.add(applyId);
            applyCalls++;
            return applyOk && applyCalls != failApplyAt;
        }

        @Override public boolean revert(long sid, UUID applyId) {
            reverted.add(applyId);
            return revertOk;
        }
    }
}
