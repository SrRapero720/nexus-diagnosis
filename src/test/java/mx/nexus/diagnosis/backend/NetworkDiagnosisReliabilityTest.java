package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.HostEvidence;
import mx.nexus.diagnosis.backend.result.ServiceInfo;
import mx.nexus.diagnosis.backend.result.TopologyHost;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.config.Settings;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertSame;

class NetworkDiagnosisReliabilityTest {
    @Test
    void publicExitBeforeTopologyCreatesConnectionNetworkWithSharedWanObject() {
        NetworkDiagnosis diagnosis = new NetworkDiagnosis();
        try {
            diagnosis.publish(List.of(), facts("192.168.1.10"), List.of());
            MultiWan.Candidate candidate = new MultiWan.Candidate("Ethernet", "{nic}", 7,
                    "192.168.1.10", "192.168.1.1");
            long now = System.currentTimeMillis();
            diagnosis.ingestWan(diagnosis.generation(), List.of(new WanProbe.Observation(candidate, "8.8.8.8",
                    List.of(), "stun", 41001, now, 2)));
            var adapter = diagnosis.snapshot().adapters().getFirst();
            var network = adapter.networks().getFirst();
            assertEquals(1, network.wans().size());
            assertEquals("8.8.8.8", network.wans().getFirst().publicIp());
            assertSame(network.wans().getFirst(), adapter.wanPaths().getFirst().exits().getFirst());
            assertTrue(network.devices().isEmpty());
        } finally { diagnosis.close(); }
    }

    @Test
    void observedWanBranchPublishesItsRouterIntoCanonicalInventory() {
        NetworkDiagnosis diagnosis = new NetworkDiagnosis();
        try {
            TopologySubnet root = subnet();
            diagnosis.publish(List.of(root), facts("192.168.1.10"), List.of());
            long generation = diagnosis.generation();
            MultiWan.Candidate candidate = new MultiWan.Candidate("Ethernet", "{nic}", 7,
                    "192.168.1.10", "192.168.1.1");
            long now = System.currentTimeMillis();
            diagnosis.ingestWan(generation, List.of(new WanProbe.Observation(candidate, "8.8.8.8",
                    List.of("192.168.1.1", "192.168.2.1"), "stun", 41001, now, 2)));
            var branch = diagnosis.snapshot().adapters().getFirst().networks().stream()
                    .filter(network -> network.cidr().equals("192.168.2.0/24")).findFirst().orElseThrow();
            assertEquals("192.168.2.1", branch.devices().getFirst().primaryIp());
            assertEquals("8.8.8.8", branch.wans().getFirst().publicIp());
        } finally { diagnosis.close(); }
    }

    @Test
    void equivalentPublicationKeepsMetadataWorkButSourceChangeCancelsIt() throws Exception {
        CountDownLatch firstEntered = new CountDownLatch(1), firstRelease = new CountDownLatch(1);
        AtomicInteger firstPublished = new AtomicInteger();
        NetworkDiagnosis stable = new NetworkDiagnosis((subnet, host, settings, adapters, fields) -> {
            firstEntered.countDown();
            awaitIgnoringInterrupt(firstRelease);
            return metadata(fields);
        });
        try (var executor = Executors.newSingleThreadExecutor(); var scheduler = Executors.newSingleThreadScheduledExecutor()) {
            stable.publish(List.of(subnet()), facts("192.168.1.10"), List.of());
            stable.enrich(subnet(), Settings.get(), facts("192.168.1.10"), executor, scheduler, 5_000, () -> true,
                    ignored -> firstPublished.incrementAndGet());
            assertTrue(firstEntered.await(2, TimeUnit.SECONDS));
            stable.publish(List.of(), facts("192.168.1.10"), List.of());
            firstRelease.countDown();
            executor.shutdown();
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            assertEquals(1, firstPublished.get());
            assertEquals("host", stable.snapshot().adapters().getFirst().networks().getFirst().devices().getFirst().name());
        } finally { stable.close(); }

        CountDownLatch secondEntered = new CountDownLatch(1), secondRelease = new CountDownLatch(1);
        AtomicInteger secondPublished = new AtomicInteger();
        NetworkDiagnosis changed = new NetworkDiagnosis((subnet, host, settings, adapters, fields) -> {
            secondEntered.countDown();
            awaitIgnoringInterrupt(secondRelease);
            return metadata(fields);
        });
        try (var executor = Executors.newSingleThreadExecutor(); var scheduler = Executors.newSingleThreadScheduledExecutor()) {
            changed.publish(List.of(subnet()), facts("192.168.1.10"), List.of());
            changed.enrich(subnet(), Settings.get(), facts("192.168.1.10"), executor, scheduler, 5_000, () -> true,
                    ignored -> secondPublished.incrementAndGet());
            assertTrue(secondEntered.await(2, TimeUnit.SECONDS));
            changed.publish(List.of(), facts("192.168.2.10"), List.of());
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
        NetworkDiagnosis diagnosis = new NetworkDiagnosis((subnet, host, settings, adapters, fields) -> {
            entered.countDown();
            while (release.getCount() > 0) {
                try { release.await(10, TimeUnit.MILLISECONDS); }
                catch (InterruptedException ignored) {}
            }
            return metadata(fields);
        });
        AtomicInteger published = new AtomicInteger();
        try (var executor = Executors.newSingleThreadExecutor(); var scheduler = Executors.newSingleThreadScheduledExecutor()) {
            diagnosis.enrich(subnet(), Settings.get(), null, executor, scheduler, 20, () -> true,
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
        NetworkDiagnosis diagnosis = new NetworkDiagnosis((subnet, host, settings, adapters, fields) -> {
            inspected.incrementAndGet();
            return metadata(fields);
        });
        try (var rejected = Executors.newSingleThreadExecutor(); var scheduler = Executors.newSingleThreadScheduledExecutor()) {
            rejected.shutdown();
            diagnosis.enrich(subnet(), Settings.get(), null, rejected, scheduler, 100, () -> true, ignored -> {});
            try (var executor = Executors.newSingleThreadExecutor()) {
                diagnosis.enrich(subnet(), Settings.get(), null, executor, scheduler, 100, () -> true,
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
        NetworkDiagnosis diagnosis = new NetworkDiagnosis((subnet, host, settings, adapters, fields) -> {
            inspected.incrementAndGet();
            return metadata(fields);
        });
        try (var executor = Executors.newSingleThreadExecutor(); var rejected = Executors.newSingleThreadScheduledExecutor()) {
            rejected.shutdown();
            diagnosis.enrich(subnet(), Settings.get(), null, executor, rejected, 100, () -> true, ignored -> {});
            try (var scheduler = Executors.newSingleThreadScheduledExecutor()) {
                diagnosis.enrich(subnet(), Settings.get(), null, executor, scheduler, 100, () -> true, ignored -> {});
                executor.shutdown();
                assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            }
            assertEquals(1, inspected.get());
        } finally { diagnosis.close(); }
    }

    @Test
    void closeCancelsBatchAndSuppressesPublication() throws Exception {
        CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
        NetworkDiagnosis diagnosis = new NetworkDiagnosis((subnet, host, settings, adapters, fields) -> {
            entered.countDown();
            while (release.getCount() > 0) {
                try { release.await(10, TimeUnit.MILLISECONDS); }
                catch (InterruptedException ignored) {}
            }
            return metadata(fields);
        });
        AtomicInteger published = new AtomicInteger();
        try (var executor = Executors.newSingleThreadExecutor(); var scheduler = Executors.newSingleThreadScheduledExecutor()) {
            diagnosis.enrich(subnet(), Settings.get(), null, executor, scheduler, 5_000, () -> true,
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
                "Dispositivo", "", "", ServiceInfo.NONE,
                fields.contains(MetadataRetries.Field.NAME), false, "", List.of());
    }

    private static TopologySubnet subnet() {
        return new TopologySubnet("lan:7:192.168.1.0/24", "", "192.168.1.0/24", "Router",
                Topology.Kind.PRIMARY_DHCP, Topology.Layout.CHAIN, 0,
                List.of(new TopologyHost("192.168.1.2", "02:11:22:33:44:55", false, "", "", HostEvidence.NONE)), "", "");
    }

    private static AdapterFacts.Snapshot facts(String ip) {
        IphlpUnicast address = new IphlpUnicast(ip, 24, 4, 3, 3);
        AdapterFacts.Nic nic = new AdapterFacts.Nic("Ethernet", "Ethernet", "02:AA:BB:CC:DD:EE", "{nic}",
                AdapterFacts.Category.ETHERNET, true, 6, 7, 7, 1_000_000_000L, 1_000_000_000L,
                1500, 1500, 10, 10, true, ip.substring(0, ip.lastIndexOf('.')) + ".1", "lan",
                List.of(address), List.of(), List.of("1.1.1.1"), List.of(), ip.substring(0, ip.lastIndexOf('.')) + ".1",
                "", false, false);
        IphlpRoute route = new IphlpRoute("0.0.0.0", 0, nic.gatewayV4(), 7, 10, false);
        return new AdapterFacts.Snapshot(List.of(nic), nic, List.of(route));
    }

    private static void awaitIgnoringInterrupt(CountDownLatch release) {
        while (release.getCount() > 0) {
            try { release.await(10, TimeUnit.MILLISECONDS); }
            catch (InterruptedException ignored) {}
        }
    }
}
