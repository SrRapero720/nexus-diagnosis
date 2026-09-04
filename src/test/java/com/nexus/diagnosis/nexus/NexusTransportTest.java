package com.nexus.diagnosis.nexus;

import java.net.DatagramSocket;
import java.net.DatagramPacket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import org.junit.jupiter.api.Test;

import com.nexus.diagnosis.nexus.NexusTransport.Client;
import com.nexus.diagnosis.nexus.NexusTransport.ClientListener;
import com.nexus.diagnosis.nexus.NexusTransport.Connection;
import com.nexus.diagnosis.nexus.NexusTransport.ConfigResult;
import com.nexus.diagnosis.nexus.NexusTransport.Configurator;
import com.nexus.diagnosis.nexus.NexusTransport.Delivery;
import com.nexus.diagnosis.nexus.NexusTransport.Identity;
import com.nexus.diagnosis.nexus.NexusTransport.Orchestrator;
import com.nexus.diagnosis.nexus.NexusTransport.OrchestratorListener;
import com.nexus.diagnosis.nexus.NexusTransport.Phase;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class NexusTransportTest {
    @Test
    void loopbackDiscoversStagesAppliesAndDeduplicatesByApplyId() throws Exception {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        int port;
        try (DatagramSocket reservation = new DatagramSocket(0, loopback)) {
            port = reservation.getLocalPort();
        }

        CountDownLatch registered = new CountDownLatch(1), connected = new CountDownLatch(1);
        CountDownLatch staged = new CountDownLatch(1), applied = new CountDownLatch(1), reverted = new CountDownLatch(1);
        CountDownLatch assignAck = new CountDownLatch(1), applyAck = new CountDownLatch(1), revertAck = new CountDownLatch(1);
        Delivery[] deliveries = new Delivery[3];
        Assignment[] seen = new Assignment[2];
        Identity[] localIdentity = {new Identity("client", "127.0.0.2", "bb", true)};
        AtomicInteger readyEvents = new AtomicInteger(), applyAcks = new AtomicInteger(), applyCalls = new AtomicInteger();

        OrchestratorListener serverEvents = new OrchestratorListener() {
            @Override public void registryChanged(List<NexusTransport.Remote> devices) {
                if (!devices.isEmpty()) registered.countDown();
            }

            @Override public void delivered(Delivery delivery) {
                if (delivery.request() == NexusProtocol.Type.ASSIGN) {
                    deliveries[0] = delivery;
                    assignAck.countDown();
                } else if (delivery.request() == NexusProtocol.Type.APPLY) {
                    deliveries[1] = delivery;
                    applyAcks.incrementAndGet();
                    applyAck.countDown();
                } else if (delivery.request() == NexusProtocol.Type.REVERT) {
                    deliveries[2] = delivery;
                    revertAck.countDown();
                }
            }
        };
        ClientListener clientEvents = new ClientListener() {
            @Override public void connectionChanged(Connection state, Identity orchestrator, String address) {
                if (state == Connection.CONNECTED) connected.countDown();
            }

            @Override public void assignmentChanged(Assignment assignment, Phase phase, String detail) {
                if (phase == Phase.STAGED) {
                    seen[0] = assignment;
                    staged.countDown();
                } else if (phase == Phase.APPLIED) {
                    seen[1] = assignment;
                    readyEvents.incrementAndGet();
                    applied.countDown();
                } else if (phase == Phase.REVERTED) {
                    reverted.countDown();
                }
            }
        };
        Configurator config = new Configurator() {
            @Override public ConfigResult apply(Assignment assignment, Runnable rehome, CountDownLatch rehomed) {
                applyCalls.incrementAndGet();
                localIdentity[0] = new Identity("client", assignment.ipv4(), "bb", true);
                rehome.run();
                try {
                    return rehomed.await(3, TimeUnit.SECONDS)
                            ? new ConfigResult(true, false, "aplicada")
                            : new ConfigResult(false, true, "watchdog");
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return new ConfigResult(false, true, "interrumpida");
                }
            }

            @Override public ConfigResult revert(Assignment assignment) {
                return new ConfigResult(true, true, "revertida");
            }
        };

        try (Orchestrator server = Orchestrator.test(new Identity("orchestrator", "127.0.0.1", "aa", true),
                serverEvents, loopback, port);
             Client client = Client.test(() -> localIdentity[0], clientEvents, config,
                     loopback, port)) {
            assertTrue(connected.await(5, TimeUnit.SECONDS), "el cliente no encontro al orquestador");
            assertTrue(registered.await(5, TimeUnit.SECONDS), "el registro no recibio al cliente");
            assertNotEquals(0, client.sid());
            assertEquals(client.sid(), server.devices().get(0).sid());
            assertEquals(client.localPort(), server.devices().get(0).sourcePort());

            UUID id = UUID.randomUUID();
            Assignment assignment = new Assignment(id, client.sid(), "cliente-uno", "192.168.10.20", 24,
                    "192.168.10.1", "fe80::14", "2001:db8::14", 64, true, List.of("1.1.1.1", "1.0.0.1"),
                    List.of("2606:4700:4700::1111", "2606:4700:4700::1001"));
            assertTrue(server.assign(assignment));
            assertTrue(staged.await(5, TimeUnit.SECONDS), "ASSIGN no llego");
            assertTrue(assignAck.await(5, TimeUnit.SECONDS), "ASSIGN_ACK no llego");
            assertEquals(assignment, seen[0]);
            assertTrue(deliveries[0].ok());
            assertNull(client.applied());

            assertTrue(server.apply(client.sid(), id));
            assertTrue(applied.await(5, TimeUnit.SECONDS), "APPLY no llego");
            assertTrue(applyAck.await(5, TimeUnit.SECONDS), "APPLY_ACK no llego");
            assertEquals(assignment, seen[1]);
            assertNotNull(client.applied());
            assertTrue(deliveries[1].ok());

            assertTrue(server.apply(client.sid(), id));
            long deadline = System.currentTimeMillis() + 3_000;
            while (applyAcks.get() < 2 && System.currentTimeMillis() < deadline) Thread.sleep(20);
            assertEquals(2, applyAcks.get(), "el duplicado debe recibir ACK");
            assertEquals(1, readyEvents.get(), "el mismo applyId no debe ejecutarse dos veces");
            assertEquals(1, applyCalls.get(), "el mismo applyId no debe escribir dos veces");

            assertTrue(server.revert(client.sid(), id));
            assertTrue(reverted.await(5, TimeUnit.SECONDS), "REVERT no llego");
            assertTrue(revertAck.await(5, TimeUnit.SECONDS), "REVERT_ACK no llego");
            assertTrue(deliveries[2].ok());
            assertNull(client.applied());
        }
    }

    @Test
    void assignmentRoundTripRejectsBrokenFieldsAndDefensivelyCopiesDns() {
        List<String> dns = new ArrayList<>(List.of("1.1.1.1"));
        Assignment a = new Assignment(UUID.randomUUID(), 7, "pc", "10.0.0.7", 24, "10.0.0.1", "fe80::7", "",
                0, false, dns, List.of());
        dns.add("8.8.8.8");
        Assignment decoded = Assignment.fromJson(a.json());
        assertEquals(a, decoded);
        assertEquals(List.of("1.1.1.1"), a.dnsV4());
        assertNull(Assignment.fromJson("{}"));
        assertNull(Assignment.fromJson("not-json"));
        assertThrows(IllegalArgumentException.class, () -> new Assignment(UUID.randomUUID(), 7, "bad name",
                "10.0.0.7", 24, "10.0.0.1", "fe80::7", "", 0, false, List.of(), List.of()));
        assertThrows(IllegalArgumentException.class, () -> new Assignment(UUID.randomUUID(), 7, "pc",
                "10.0.0.7", 24, "10.0.1.1", "fe80::7", "", 0, false, List.of(), List.of()));
        assertThrows(IllegalArgumentException.class, () -> new Assignment(UUID.randomUUID(), 7, "pc",
                "10.0.0.1", 24, "10.0.0.1", "fe80::7", "", 0, false, List.of(), List.of()));
        assertThrows(IllegalArgumentException.class, () -> new Assignment(UUID.randomUUID(), 7, "pc",
                "10.0.0.7", 24, "10.0.0.1", "2001:db8::7", "", 0, false, List.of(), List.of()));
        assertThrows(IllegalArgumentException.class, () -> new Assignment(UUID.randomUUID(), 7, "pc",
                "10.0.0.7", 24, "10.0.0.1", "fe80::7", "", 0, false,
                List.of("2001:db8::53"), List.of()));
    }

    @Test
    void orchestratorRejectsOldSequenceAndRegistryUsesSid() throws Exception {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        int port;
        try (DatagramSocket reservation = new DatagramSocket(0, loopback)) {
            port = reservation.getLocalPort();
        }
        try (Orchestrator server = Orchestrator.test(new Identity("orch", "127.0.0.1", "aa", true), null,
                loopback, port);
             DatagramSocket raw = new DatagramSocket(0, loopback)) {
            long sid = 77;
            byte[] hello = new Identity("client", "127.0.0.2", "bb", true).json().getBytes(StandardCharsets.UTF_8);
            send(raw, port, new NexusProtocol.Frame(NexusProtocol.Type.HELLO, sid, 2, 0, null, hello));
            await(() -> server.devices().size() == 1, "HELLO no registro el sid");
            assertEquals(sid, server.devices().get(0).sid());

            UUID id = UUID.randomUUID();
            Assignment assignment = new Assignment(id, sid, "client", "10.0.0.2", 24, "10.0.0.1",
                    "fe80::2", "", 0, false, List.of(), List.of());
            assertTrue(server.assign(assignment));
            assertFalse(server.apply(sid, id), "un sid no debe aceptar dos ordenes fiables simultaneas");

            send(raw, port, new NexusProtocol.Frame(NexusProtocol.Type.BYE, sid, 1, 0, null, new byte[0]));
            Thread.sleep(250);
            assertEquals(1, server.devices().size(), "una secuencia vieja elimino el peer");

            send(raw, port, new NexusProtocol.Frame(NexusProtocol.Type.BYE, sid, 3, 0, null, new byte[0]));
            await(() -> server.devices().isEmpty(), "BYE nuevo no elimino el peer");
        }
    }

    private static void send(DatagramSocket socket, int port, NexusProtocol.Frame frame) throws Exception {
        byte[] data = NexusProtocol.encode(frame);
        socket.send(new DatagramPacket(data, data.length, new InetSocketAddress(InetAddress.getLoopbackAddress(), port)));
    }

    private static void await(BooleanSupplier condition, String message) throws Exception {
        long deadline = System.currentTimeMillis() + 3_000;
        while (!condition.getAsBoolean() && System.currentTimeMillis() < deadline) Thread.sleep(20);
        assertTrue(condition.getAsBoolean(), message);
    }
}
