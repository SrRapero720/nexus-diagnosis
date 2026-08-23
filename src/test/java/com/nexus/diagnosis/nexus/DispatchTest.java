package com.nexus.diagnosis.nexus;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.nexus.diagnosis.nexus.NexusProtocol.Type;
import com.nexus.diagnosis.nexus.NexusTransport.Delivery;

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
                List.of("2606:4700:4700::1111"), "192.168.50.1", "2001:db8:50::/64"));
        assertEquals(2, sender.assigned.size());
        Assignment assignment = sender.assigned.getFirst();
        assertEquals(24, assignment.prefixLength());
        assertEquals("192.168.50.20", assignment.ipv4());
        assertEquals("fe80::14", assignment.ipv6LinkLocal());
        assertEquals("2001:db8:50::14", assignment.ipv6Global());
        assertFalse(dispatch.apply());

        dispatch.delivered(delivery(assignment, Type.ASSIGN, true));
        assertEquals(Dispatch.State.ASSIGNING, dispatch.status().state());
        dispatch.delivered(delivery(sender.assigned.getLast(), Type.ASSIGN, true));
        assertEquals(Dispatch.State.READY, dispatch.status().state());
        assertTrue(dispatch.apply());
        assertEquals(2, sender.applied.size());
    }

    @Test
    void applyFinishesOnlyAfterTheClientConfirmsTheRealWrite() {
        FakeSender sender = new FakeSender();
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "10.0.0", 8, 8);
        Device device = device(9, "client", group.slots().getFirst());
        dispatch.assign(List.of(device), List.of(), List.of(), "10.0.0.1", "");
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
    void failedSendOrAckAbortsTheBarrier() {
        FakeSender sender = new FakeSender();
        sender.assignOk = false;
        Dispatch dispatch = new Dispatch(sender, null);
        Group group = new Group("Office", "172.16.2", 5, 5);
        Device device = device(15, "client", group.slots().getFirst());

        assertFalse(dispatch.assign(List.of(device), List.of(), List.of(), "172.16.2.1", ""));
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
        dispatch.assign(List.of(first, second), List.of(), List.of(), "192.168.60.1", "");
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
        dispatch.assign(List.of(first, second), List.of(), List.of(), "192.168.70.1", "");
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
        dispatch.assign(List.of(device), List.of(), List.of(), "10.20.30.1", "");
        Assignment assignment = sender.assigned.getFirst();
        dispatch.delivered(delivery(assignment, Type.ASSIGN, true));
        dispatch.apply();
        dispatch.delivered(delivery(assignment, Type.APPLY, true));

        sender.revertOk = false;
        assertFalse(dispatch.revert(device.sid()));
        assertTrue(dispatch.canRevert(device.sid()), "un envío fallido no debe bloquear el reintento");
    }

    @Test
    void rejectsMoreThanTwoDnsOrTheWrongFamily() {
        Dispatch dispatch = new Dispatch(new FakeSender(), null);
        Group group = new Group("Office", "192.168.1", 10, 10);
        Device device = device(20, "client", group.slots().getFirst());

        assertThrows(IllegalArgumentException.class, () -> dispatch.assign(List.of(device),
                List.of("1.1.1.1", "8.8.8.8", "9.9.9.9"), List.of(), "192.168.1.1", ""));
        assertThrows(IllegalArgumentException.class, () -> dispatch.assign(List.of(device),
                List.of("2001:4860:4860::8888"), List.of(), "192.168.1.1", ""));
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
                "192.168.80.1", ""));
        assertTrue(sender.assigned.isEmpty());

        occupied.slot().occupancy(Slot.Occupancy.UNKNOWN);
        assertThrows(IllegalArgumentException.class, () -> dispatch.assign(List.of(occupied), List.of(), List.of(),
                "192.168.80.1", ""));
        assertTrue(sender.assigned.isEmpty());

        Group first = new Group("First", "192.168.81", 20, 20);
        Group second = new Group("Second", "192.168.81", 20, 20);
        Device a = device(62, "a", first.slots().getFirst());
        Device b = device(63, "b", second.slots().getFirst());
        assertThrows(IllegalArgumentException.class, () -> dispatch.assign(List.of(a, b), List.of(), List.of(),
                "192.168.81.1", ""));
        assertTrue(sender.assigned.isEmpty());
    }

    private static Device device(long sid, String host, Slot slot) {
        Device device = new Device(sid);
        device.update(host, host, "192.168.1.2", "00:11:22:33:44:55", true, true, true, "", "", "", 1);
        slot.group().assign(device, slot);
        slot.occupancy(Slot.Occupancy.FREE_NO_EVIDENCE);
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
