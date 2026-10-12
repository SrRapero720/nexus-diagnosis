package mx.nexus.diagnosis.orchestrator;

import mx.nexus.diagnosis.component.WanValidator;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.data.Adapter;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetworkDiagnosisReliabilityTest {
    @Test
    void branchlessPublicIpStaysOnItsConnectionWithoutCreatingMapNodes() {
        NetworkDiagnosis diagnosis = new NetworkDiagnosis();
        try {
            diagnosis.publish(List.of(), facts("192.168.1.10"), List.of(), "");
            diagnosis.ingest(diagnosis.generation(), round(new WanValidator.Trace(41001, Ip.parse("8.8.8.8"), List.of())));
            var adapter = diagnosis.snapshot().adapters().getFirst();
            assertTrue(adapter.networks().isEmpty(), "a public IP never creates a map node");
            Wan wan = adapter.wanPaths().getFirst().wans().getFirst();
            assertEquals(Ip.parse("8.8.8.8"), wan.publicIp());
            assertNull(wan.hop());
            assertTrue(wan.branchId().isEmpty());
        } finally { diagnosis.close(); }
    }

    @Test
    void observedWanBranchPublishesItsRouterAndItsValidatedPublicIp() {
        NetworkDiagnosis diagnosis = new NetworkDiagnosis();
        try {
            diagnosis.publish(List.of(subnet()), facts("192.168.1.10"), List.of(), "");
            diagnosis.ingest(diagnosis.generation(), round(new WanValidator.Trace(41001, Ip.parse("8.8.8.8"),
                    List.of(Ip.parse("192.168.1.1"), Ip.parse("192.168.2.1")))));
            var branch = diagnosis.snapshot().adapters().getFirst().networks().stream()
                    .filter(network -> network.anchor().text().equals("192.168.2.0/24")).findFirst().orElseThrow();
            assertEquals(Ip.parse("192.168.2.1"), branch.devices().getFirst().ip());
            assertEquals(Ip.parse("8.8.8.8"), branch.wans().getFirst().publicIp());
            assertEquals(Ip.parse("192.168.2.1"), branch.wans().getFirst().hop());

            diagnosis.publish(List.of(subnet()), facts("192.168.1.10"), List.of(), "");
            assertEquals(1, diagnosis.snapshot().adapters().getFirst().wanPaths().getFirst().wans().size(),
                    "the WAN lives while its private branch stays in the map");
            diagnosis.publish(List.of(), facts("192.168.1.11"), List.of(), "");
            assertTrue(diagnosis.snapshot().adapters().getFirst().wanPaths().isEmpty(), "a new network context forgets every WAN");
        } finally { diagnosis.close(); }
    }

    @Test
    void roundsFromAnOlderContextAreDiscarded() {
        NetworkDiagnosis diagnosis = new NetworkDiagnosis();
        try {
            diagnosis.publish(List.of(subnet()), facts("192.168.1.10"), List.of(), "");
            long stale = diagnosis.generation();
            diagnosis.publish(List.of(), facts("192.168.1.11"), List.of(), "");
            diagnosis.ingest(stale, round(new WanValidator.Trace(41001, Ip.parse("8.8.8.8"), List.of())));
            assertTrue(diagnosis.snapshot().adapters().getFirst().wanPaths().isEmpty());
        } finally { diagnosis.close(); }
    }

    @Test
    void aWanLivesWhileItsLocalIpAnswersAndIsRetiredWithItsBranchOnlyAfterItsRouterStopsAnswering() {
        NetworkDiagnosis diagnosis = new NetworkDiagnosis();
        try {
            diagnosis.publish(List.of(subnet()), facts("192.168.1.10"), List.of(), "");
            WanValidator.Trace through = new WanValidator.Trace(41001, Ip.parse("8.8.8.8"), List.of(Ip.parse("192.168.1.1"), Ip.parse("192.168.2.1")));
            diagnosis.ingest(diagnosis.generation(), round(through));
            Segment branch = diagnosis.frame().nodes().stream().filter(node -> node.id().startsWith("path:")).findFirst().orElseThrow();
            long validated = wans(diagnosis).getFirst().validatedAt();
            // EL ECO DIRECTO A LA IP LOCAL MANTIENE VIVA LA WAN AUNQUE SU IP PUBLICA NO SE VUELVA A VALIDAR
            for (int round = 0; round < 6; round++) {
                diagnosis.publish(List.of(subnet(), branch), facts("192.168.1.10"), List.of(), "");
                diagnosis.ingest(diagnosis.generation(), reachable(Ip.parse("192.168.2.1")));
            }
            assertEquals(1, wans(diagnosis).size());
            assertEquals(validated, wans(diagnosis).getFirst().validatedAt(), "availability is not a new public validation");
            // SIN TRAZA NI ECO, TRES RONDAS MEDIDAS DEJAN AL ROUTER SIN RESPUESTA Y RETIRAN LA WAN CON SU RAMA
            diagnosis.publish(List.of(subnet(), branch), facts("192.168.1.10"), List.of(), "");
            diagnosis.publish(List.of(subnet(), branch), facts("192.168.1.10"), List.of(), "");
            assertEquals(1, wans(diagnosis).size(), "two silent rounds only mark the router pending");
            diagnosis.publish(List.of(subnet(), branch), facts("192.168.1.10"), List.of(), "");
            assertTrue(wans(diagnosis).isEmpty());
            assertTrue(diagnosis.frame().nodes().stream().noneMatch(node -> node.id().equals(branch.id())));
            assertTrue(diagnosis.retained().stream().noneMatch(node -> node.id().equals(branch.id())));
            // UNA TRAZA QUE VUELVE A VER EL ROUTER RECONSTRUYE LA RAMA Y SU WAN
            diagnosis.ingest(diagnosis.generation(), round(through));
            assertEquals(Ip.parse("192.168.2.1"), wans(diagnosis).getFirst().hop());
            assertTrue(diagnosis.frame().nodes().stream().anyMatch(node -> node.id().equals(branch.id())));
        } finally { diagnosis.close(); }
    }

    private static List<Wan> wans(NetworkDiagnosis diagnosis) {
        return diagnosis.snapshot().adapters().getFirst().wanPaths().stream().flatMap(path -> path.wans().stream()).toList();
    }

    private static WanValidator.Round reachable(Ip hop) {
        Wan.Connection connection = new Wan.Connection("Ethernet", "{nic}", 7, Ip.parse("192.168.1.10"), Ip.parse("192.168.1.1"));
        return new WanValidator.Round(List.of(connection), List.of(new WanValidator.Sample(connection, List.of(), List.of(),
                List.of(hop), 24, 0, 0)));
    }

    private static WanValidator.Round round(WanValidator.Trace trace) {
        Wan.Connection connection = new Wan.Connection("Ethernet", "{nic}", 7, Ip.parse("192.168.1.10"), Ip.parse("192.168.1.1"));
        return new WanValidator.Round(List.of(connection), List.of(new WanValidator.Sample(connection, List.of(trace),
                List.of(), List.of(), 24, 24, 3)));
    }

    @Test
    void equivalentPublicationKeepsMetadataWorkButSourceChangeCancelsIt() throws Exception {
        CountDownLatch firstEntered = new CountDownLatch(1), firstRelease = new CountDownLatch(1);
        AtomicInteger firstPublished = new AtomicInteger();
        NetworkDiagnosis stable = new NetworkDiagnosis((subnet, host, adapters, fields) -> {
            firstEntered.countDown();
            awaitIgnoringInterrupt(firstRelease);
            return metadata(fields);
        });
        try (var executor = Executors.newSingleThreadExecutor(); var scheduler = Executors.newSingleThreadScheduledExecutor()) {
            stable.publish(List.of(subnet()), facts("192.168.1.10"), List.of(), "");
            stable.enrich(subnet(), facts("192.168.1.10"), executor, scheduler, 5_000, () -> true,
                    ignored -> firstPublished.incrementAndGet());
            assertTrue(firstEntered.await(2, TimeUnit.SECONDS));
            stable.publish(List.of(), facts("192.168.1.10"), List.of(), "");
            firstRelease.countDown();
            executor.shutdown();
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            assertEquals(1, firstPublished.get());
            assertEquals("host", stable.snapshot().adapters().getFirst().networks().getFirst().devices().getFirst().name());
        } finally { stable.close(); }

        CountDownLatch secondEntered = new CountDownLatch(1), secondRelease = new CountDownLatch(1);
        AtomicInteger secondPublished = new AtomicInteger();
        NetworkDiagnosis changed = new NetworkDiagnosis((subnet, host, adapters, fields) -> {
            secondEntered.countDown();
            awaitIgnoringInterrupt(secondRelease);
            return metadata(fields);
        });
        try (var executor = Executors.newSingleThreadExecutor(); var scheduler = Executors.newSingleThreadScheduledExecutor()) {
            changed.publish(List.of(subnet()), facts("192.168.1.10"), List.of(), "");
            changed.enrich(subnet(), facts("192.168.1.10"), executor, scheduler, 5_000, () -> true,
                    ignored -> secondPublished.incrementAndGet());
            assertTrue(secondEntered.await(2, TimeUnit.SECONDS));
            changed.publish(List.of(), facts("192.168.2.10"), List.of(), "");
            secondRelease.countDown();
            executor.shutdown();
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            assertEquals(0, secondPublished.get());
            assertTrue(changed.snapshot().adapters().getFirst().networks().isEmpty());
        } finally { changed.close(); }
    }

    @Test
    void cutoffRejectsLateInspectorThatIgnoresInterruption() throws Exception {
        CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
        NetworkDiagnosis diagnosis = new NetworkDiagnosis((subnet, host, adapters, fields) -> {
            entered.countDown();
            while (release.getCount() > 0) {
                try { release.await(10, TimeUnit.MILLISECONDS); }
                catch (InterruptedException ignored) {}
            }
            return metadata(fields);
        });
        AtomicInteger published = new AtomicInteger();
        try (var executor = Executors.newSingleThreadExecutor(); var scheduler = Executors.newSingleThreadScheduledExecutor()) {
            diagnosis.enrich(subnet(), null, executor, scheduler, 20, () -> true,
                    ignored -> published.incrementAndGet());
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            Thread.sleep(80);
            release.countDown();
            executor.shutdown();
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            assertEquals(0, published.get());
        } finally { diagnosis.close(); }
    }

    @Test
    void rejectedExecutorReleasesClaimsForNextBatch() throws Exception {
        AtomicInteger inspected = new AtomicInteger(), published = new AtomicInteger();
        NetworkDiagnosis diagnosis = new NetworkDiagnosis((subnet, host, adapters, fields) -> {
            inspected.incrementAndGet();
            return metadata(fields);
        });
        try (var rejected = Executors.newSingleThreadExecutor(); var scheduler = Executors.newSingleThreadScheduledExecutor()) {
            rejected.shutdown();
            diagnosis.enrich(subnet(), null, rejected, scheduler, 100, () -> true, ignored -> {});
            try (var executor = Executors.newSingleThreadExecutor()) {
                diagnosis.enrich(subnet(), null, executor, scheduler, 100, () -> true,
                        ignored -> published.incrementAndGet());
                executor.shutdown();
                assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            }
            assertEquals(1, inspected.get());
            assertEquals(1, published.get());
        } finally { diagnosis.close(); }
    }

    @Test
    void rejectedSchedulerReleasesClaimsWithoutStartingInspector() throws Exception {
        AtomicInteger inspected = new AtomicInteger();
        NetworkDiagnosis diagnosis = new NetworkDiagnosis((subnet, host, adapters, fields) -> {
            inspected.incrementAndGet();
            return metadata(fields);
        });
        try (var executor = Executors.newSingleThreadExecutor(); var rejected = Executors.newSingleThreadScheduledExecutor()) {
            rejected.shutdown();
            diagnosis.enrich(subnet(), null, executor, rejected, 100, () -> true, ignored -> {});
            try (var scheduler = Executors.newSingleThreadScheduledExecutor()) {
                diagnosis.enrich(subnet(), null, executor, scheduler, 100, () -> true, ignored -> {});
                executor.shutdown();
                assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            }
            assertEquals(1, inspected.get());
        } finally { diagnosis.close(); }
    }

    @Test
    void closeCancelsBatchAndSuppressesPublication() throws Exception {
        CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
        NetworkDiagnosis diagnosis = new NetworkDiagnosis((subnet, host, adapters, fields) -> {
            entered.countDown();
            while (release.getCount() > 0) {
                try { release.await(10, TimeUnit.MILLISECONDS); }
                catch (InterruptedException ignored) {}
            }
            return metadata(fields);
        });
        AtomicInteger published = new AtomicInteger();
        try (var executor = Executors.newSingleThreadExecutor(); var scheduler = Executors.newSingleThreadScheduledExecutor()) {
            diagnosis.enrich(subnet(), null, executor, scheduler, 5_000, () -> true,
                    ignored -> published.incrementAndGet());
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            diagnosis.close();
            release.countDown();
            executor.shutdown();
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            assertEquals(0, published.get());
        }
    }

    private static NetworkDiagnosis.Metadata metadata(Set<MetadataRetries.Field> fields) {
        return new NetworkDiagnosis.Metadata(fields.contains(MetadataRetries.Field.NAME) ? "host" : "",
                DeviceKind.GENERIC, "", "", ServiceInfo.NONE,
                fields.contains(MetadataRetries.Field.NAME), false, null, List.of());
    }

    private static Segment subnet() {
        return new Segment("lan:7:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "Router",
                Segment.Kind.PRIMARY_DHCP, Segment.Layout.CHAIN, 0,
                List.of(new Device(Ip.parse("192.168.1.2"), Mac.parse("02:11:22:33:44:55"), false, null, null, HostEvidence.NONE)), "", "");
    }

    private static Adapter.Snapshot facts(String ip) {
        AssignedIp address = new AssignedIp(Ip.parse(ip), 24, 4, 3, 3);
        Adapter nic = new Adapter("Ethernet", "Ethernet", Mac.parse("02:AA:BB:CC:DD:EE"), "{nic}",
                Adapter.Category.ETHERNET, true, 6, 7, 7, 1_000_000_000L, 1_000_000_000L,
                1500, 1500, 10, 10, true, Ip.parse(ip.substring(0, ip.lastIndexOf('.')) + ".1"), "lan",
                List.of(address), List.of(), List.of(Ip.parse("1.1.1.1")), List.of(), Ip.parse(ip.substring(0, ip.lastIndexOf('.')) + ".1"),
                null, false, false);
        Route route = new Route(Prefix.parse("0.0.0.0/0"), nic.gatewayV4(), 7, 10, false);
        return new Adapter.Snapshot(List.of(nic), nic, List.of(route));
    }

    private static void awaitIgnoringInterrupt(CountDownLatch release) {
        while (release.getCount() > 0) {
            try { release.await(10, TimeUnit.MILLISECONDS); }
            catch (InterruptedException ignored) {}
        }
    }
}
