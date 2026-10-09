package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.Socket;
import java.net.SocketAddress;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PortScannerTest {
    @Test
    void closeCompletesQueuedScans() throws Exception {
        CountDownLatch connecting = new CountDownLatch(1);
        try (PortScanner scanner = new PortScanner(1, () -> {
            connecting.countDown();
            return new BlockingSocket();
        })) {
            PortScanner.Scope scope = new PortScanner.Scope(List.of("192.168.50.77"), List.of());
            PortScanner.Handle first = scanner.scan("192.168.50.77", scope, 1, 10, 2_000, null);
            assertTrue(connecting.await(1, TimeUnit.SECONDS));
            PortScanner.Handle queued = scanner.scan("192.168.50.77", scope, 1, 10, 2_000, null);
            scanner.close();
            assertTrue(first.completion().get(2, TimeUnit.SECONDS).cancelled());
            PortScanner.Summary summary = queued.completion().get(2, TimeUnit.SECONDS);
            assertTrue(summary.cancelled());
            assertEquals(0, summary.started());
        }
    }

    @Test
    void socketCreationFailureReportsEveryPortAndCompletes() throws Exception {
        try (PortScanner scanner = new PortScanner(1, () -> {
            throw new IllegalStateException("socket unavailable");
        })) {
            PortScanner.Handle handle = scanner.scan("192.168.50.77",
                    new PortScanner.Scope(List.of("192.168.50.77"), List.of()), 1, 3, 500, null);
            PortScanner.Summary summary = handle.completion().get(2, TimeUnit.SECONDS);
            assertEquals(3, summary.errors());
            assertEquals(3, summary.tested());
            assertFalse(summary.cancelled());
        }
    }

    @Test
    void scopeAllowsObservedPrivateAddress() {
        PortScanner.Scope scope = new PortScanner.Scope(List.of("192.168.50.77"), List.of());
        assertNull(PortScanner.validate("192.168.50.77", scope, 1, 65_535));
    }

    @Test
    void scopeAllowsPrivateHostOnLinkButRejectsNetworkAndBroadcast() {
        PortScanner.Scope scope = PortScanner.Scope.of("192.168.50.20", 24, List.of());
        assertNull(PortScanner.validate("192.168.50.77", scope, 1, 1));
        assertNotNull(PortScanner.validate("192.168.50.0", scope, 1, 1));
        assertNotNull(PortScanner.validate("192.168.50.255", scope, 1, 1));
    }

    @Test
    void scopeRejectsPublicAndMalformedTargetsAndPortRanges() {
        PortScanner.Scope scope = PortScanner.Scope.of("192.168.50.20", 24, List.of());
        assertNotNull(PortScanner.validate("8.8.8.8", scope, 1, 1));
        assertNotNull(PortScanner.validate("192.168.50.77", scope, 0, 1));
        assertNotNull(PortScanner.validate("192.168.50.77", scope, 1, 65_536));
        assertNotNull(PortScanner.validate("not-an-ip", scope, 1, 1));
    }

    @Test
    void cancellationStartsOnlyWorkersAndDoesNotReportQueuedPorts() throws Exception {
        int concurrency = 3;
        AtomicInteger created = new AtomicInteger();
        CountDownLatch workersStarted = new CountDownLatch(concurrency);
        List<PortScanner.Result> results = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        try (PortScanner scanner = new PortScanner(concurrency, () -> {
            created.incrementAndGet();
            workersStarted.countDown();
            return new BlockingSocket();
        })) {
            PortScanner.Handle handle = scanner.scan("192.168.50.77",
                    new PortScanner.Scope(List.of("192.168.50.77"), List.of()), 1, PortScanner.MAX_PORT, 2_000,
                    results::add);

            assertTrue(workersStarted.await(1, TimeUnit.SECONDS));
            assertEquals(concurrency, created.get());
            assertTrue(handle.cancel());
            PortScanner.Summary summary = handle.completion().get(2, TimeUnit.SECONDS);

            assertTrue(summary.cancelled());
            assertEquals(concurrency, summary.started());
            assertEquals(concurrency, results.size());
            assertEquals(Set.of(1, 2, 3), results.stream().map(PortScanner.Result::port).collect(java.util.stream.Collectors.toSet()));
            assertFalse(results.stream().anyMatch(result -> result.status() != PortScanner.Status.CANCELLED));
        }
    }

    @Test
    void cancellationAfterClaimStillReportsThatPort() throws Exception {
        CountDownLatch claimed = new CountDownLatch(1);
        CountDownLatch continueProbe = new CountDownLatch(1);
        List<PortScanner.Result> results = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        try (PortScanner scanner = new PortScanner(1, BlockingSocket::new, port -> {
            claimed.countDown();
            try {
                continueProbe.await(1, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        })) {
            PortScanner.Handle handle = scanner.scan("192.168.50.77",
                    new PortScanner.Scope(List.of("192.168.50.77"), List.of()), 1, PortScanner.MAX_PORT, 2_000,
                    results::add);

            assertTrue(claimed.await(1, TimeUnit.SECONDS));
            assertTrue(handle.cancel());
            continueProbe.countDown();
            PortScanner.Summary summary = handle.completion().get(2, TimeUnit.SECONDS);

            assertEquals(1, summary.started());
            assertEquals(1, results.size());
            assertEquals(1, results.getFirst().port());
            assertEquals(PortScanner.Status.CANCELLED, results.getFirst().status());
        }
    }

    private static final class BlockingSocket extends Socket {
        private final CountDownLatch closed = new CountDownLatch(1);

        @Override public void connect(SocketAddress endpoint, int timeout) throws IOException {
            try {
                closed.await(timeout + 1_000L, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            throw new java.net.SocketException("closed");
        }

        @Override public void close() {
            closed.countDown();
        }
    }
}
