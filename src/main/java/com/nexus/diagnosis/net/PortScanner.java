package com.nexus.diagnosis.net;

import static com.nexus.diagnosis.config.Timing.*;

import com.nexus.diagnosis.config.Settings;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.IntConsumer;

/** Escáner TCP cancelable y limitado a un destino IPv4 privado observado o on-link. */
public final class PortScanner implements AutoCloseable {
    public static final int MIN_PORT = 1;
    public static final int MAX_PORT = 65_535;
    public static final int MAX_CONCURRENCY = 64;
    private static final int DEFAULT_TIMEOUT_MS = 500;
    private static final int MAX_TIMEOUT_MS = 2_000;

    private final ExecutorService executor;
    private final SocketFactory socketFactory;
    private final IntConsumer claimedHook;
    private final Set<ScanState> active = ConcurrentHashMap.newKeySet();
    private volatile boolean closed;

    /** Crea el socket de una sonda; el constructor de pruebas evita acceder a la red real. */
    @FunctionalInterface
    interface SocketFactory {
        Socket create();
    }

    /** Describe una interfaz on-link permitida para el escaneo. */
    public record Network(String address, int prefix) {}

    /** Allowlist de IPs observadas y redes directamente conectadas. */
    public record Scope(List<String> observed, List<Network> onLink) {
        public Scope {
            observed = observed == null ? List.of() : List.copyOf(observed);
            onLink = onLink == null ? List.of() : List.copyOf(onLink);
        }

        public static Scope of(String localAddress, int prefix, Collection<String> observed) {
            return new Scope(observed == null ? List.of() : new ArrayList<>(observed),
                    localAddress == null ? List.of() : List.of(new Network(localAddress, prefix)));
        }
    }

    public enum Status { OPEN, CLOSED, ERROR, CANCELLED }

    public record Result(String address, int port, Status status, long latencyMs) {}

    public record Summary(String address, int firstPort, int lastPort, int started, int tested, int open,
                          int closed, int errors, boolean cancelled) {}

    public interface Handle extends AutoCloseable {
        boolean cancel();
        CompletableFuture<Summary> completion();
        @Override default void close() { cancel(); }
    }

    public PortScanner() {
        this(MAX_CONCURRENCY);
    }

    public PortScanner(int concurrency) {
        this(concurrency, Socket::new, port -> {});
    }

    PortScanner(int concurrency, SocketFactory socketFactory) {
        this(concurrency, socketFactory, port -> {});
    }

    PortScanner(int concurrency, SocketFactory socketFactory, IntConsumer claimedHook) {
        if (concurrency < 1 || concurrency > MAX_CONCURRENCY) throw new IllegalArgumentException("concurrency must be 1..64");
        if (socketFactory == null) throw new NullPointerException("socketFactory");
        if (claimedHook == null) throw new NullPointerException("claimedHook");
        this.socketFactory = socketFactory;
        this.claimedHook = claimedHook;
        executor = Executors.newFixedThreadPool(concurrency, ThreadTool.daemon("nexus-port-scan"));
    }

    /** Escanea el rango indicado, notificando cada puerto desde un hilo de trabajo. */
    public Handle scan(String address, Scope scope, int firstPort, int lastPort, int timeoutMs,
                       Consumer<Result> onResult) {
        String reason = validate(address, scope, firstPort, lastPort);
        if (closed) throw new IllegalStateException("port scanner is closed");
        if (reason != null) throw new IllegalArgumentException(reason);
        ScanState state = new ScanState(address, firstPort, lastPort, boundedTimeout(timeoutMs), onResult);
        active.add(state);
        state.start();
        return state;
    }

    public Handle scan(String address, Scope scope, Consumer<Result> onResult) {
        return scan(address, scope, MIN_PORT, MAX_PORT, Settings.get().timing(PORT_TIMEOUT), onResult);
    }

    /** Valida sin abrir sockets que el destino pertenece al alcance privado autorizado. */
    public static String validate(String address, Scope scope, int firstPort, int lastPort) {
        Inet4Address target = privateV4(address);
        if (target == null) return "solo se permiten literales IPv4 privadas";
        if (scope == null) return "scope requerido";
        if (firstPort < MIN_PORT || lastPort > MAX_PORT || firstPort > lastPort)
            return "rango de puertos fuera de 1..65535";
        if (scope.observed().stream().anyMatch(ip -> target.getHostAddress().equals(ip))) return null;
        long targetValue = IpTools.v4Int(target.getHostAddress());
        for (Network network: scope.onLink()) {
            if (network == null || network.prefix() <= 0 || network.prefix() >= 31) continue;
            if (!IpTools.isPrivate(network.address())) continue;
            long local = IpTools.v4Int(network.address());
            if (local < 0) continue;
            long mask = IpTools.maskOf(network.prefix());
            long networkValue = local & mask;
            long broadcast = networkValue | (~mask & 0xFFFFFFFFL);
            if ((targetValue & mask) == networkValue && targetValue != networkValue && targetValue != broadcast) return null;
        }
        return "destino IPv4 no observado ni perteneciente al enlace local";
    }

    private void probe(ScanState state, int port) {
        if (state.cancelled()) {
            state.emit(new Result(state.address, port, Status.CANCELLED, 0));
            return;
        }
        Socket socket = socketFactory.create();
        state.track(socket);
        Result result;
        long start = System.nanoTime();
        try {
            if (state.cancelled()) {
                result = new Result(state.address, port, Status.CANCELLED, 0);
            } else {
                socket.connect(new InetSocketAddress(state.address, port), state.timeoutMs);
                result = new Result(state.address, port, state.cancelled() ? Status.CANCELLED : Status.OPEN,
                        elapsedMs(start));
            }
        } catch (java.net.SocketTimeoutException | java.net.ConnectException e) {
            result = new Result(state.address, port, state.cancelled() ? Status.CANCELLED : Status.CLOSED,
                    elapsedMs(start));
        } catch (IOException | RuntimeException e) {
            result = new Result(state.address, port, state.cancelled() ? Status.CANCELLED : Status.ERROR,
                    elapsedMs(start));
        } finally {
            state.untrack(socket);
            closeQuietly(socket);
        }
        state.emit(result);
    }

    private static long elapsedMs(long start) {
        return Math.max(0, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start));
    }

    @Override public void close() {
        if (closed) return;
        closed = true;
        for (ScanState scan: active) scan.cancel();
        executor.shutdownNow();
    }

    private static Inet4Address privateV4(String address) {
        java.net.InetAddress parsed = IpTools.parseIp(address);
        return parsed instanceof Inet4Address && IpTools.isPrivate(parsed.getHostAddress())
                ? (Inet4Address) parsed : null;
    }

    private static int boundedTimeout(int timeoutMs) {
        return Math.min(MAX_TIMEOUT_MS, Math.max(100, timeoutMs <= 0 ? DEFAULT_TIMEOUT_MS : timeoutMs));
    }

    private final class ScanState implements Handle {
        private final String address;
        private final int firstPort, lastPort, timeoutMs;
        private final Consumer<Result> onResult;
        private final CompletableFuture<Summary> completion = new CompletableFuture<>();
        private final Set<Socket> sockets = java.util.concurrent.ConcurrentHashMap.newKeySet();
        private int nextPort, workers, started, tested, open, closedPorts, errors;
        private boolean launching = true;
        private volatile boolean cancelled;

        private ScanState(String address, int firstPort, int lastPort, int timeoutMs, Consumer<Result> onResult) {
            this.address = address;
            this.firstPort = firstPort;
            this.lastPort = lastPort;
            this.nextPort = firstPort;
            this.timeoutMs = timeoutMs;
            this.onResult = onResult;
        }

        private void start() {
            int requested = Math.min(lastPort - firstPort + 1, executorConcurrency());
            for (int i = 0; i < requested; i++) {
                synchronized (this) {
                    if (cancelled) break;
                    workers++;
                }
                try {
                    executor.execute(this::worker);
                } catch (RejectedExecutionException e) {
                    synchronized (this) {
                        workers--;
                    }
                    break;
                }
            }
            synchronized (this) {
                launching = false;
                finishIfDone();
            }
        }

        private int executorConcurrency() {
            return Math.min(MAX_CONCURRENCY, Math.max(1, ((ThreadPoolExecutor) executor).getMaximumPoolSize()));
        }

        private void worker() {
            try {
                while (true) {
                    int port;
                    synchronized (this) {
                        if (cancelled || nextPort > lastPort) return;
                        port = nextPort++;
                        started++;
                    }
                    try {
                        claimedHook.accept(port);
                    } catch (RuntimeException ignored) {
                        // EL HOOK DE PRUEBA NO FORMA PARTE DEL RESULTADO DE LA SONDA.
                    }
                    probe(this, port);
                }
            } finally {
                synchronized (this) {
                    workers--;
                    finishIfDone();
                }
            }
        }

        private synchronized boolean cancelled() {
            return cancelled;
        }

        private void track(Socket socket) {
            sockets.add(socket);
            if (cancelled) closeQuietly(socket);
        }

        private void untrack(Socket socket) {
            sockets.remove(socket);
        }

        private void emit(Result result) {
            synchronized (this) {
                if (result.status() == Status.OPEN) open++;
                else if (result.status() == Status.CLOSED) closedPorts++;
                else if (result.status() == Status.ERROR) errors++;
                if (result.status() != Status.CANCELLED) tested++;
            }
            try {
                if (onResult != null) onResult.accept(result);
            } catch (RuntimeException ignored) {
                // EL CALLBACK DE LA UI NO DEBE ABORTAR EL RESTO DEL ESCANEO.
            }
        }

        private synchronized void finishIfDone() {
            if (launching || workers != 0 || (!completion.isDone() && nextPort <= lastPort && !cancelled)) return;
            if (completion.isDone()) return;
            completion.complete(new Summary(address, firstPort, lastPort, started, tested, open, closedPorts,
                    errors, cancelled));
            active.remove(this);
        }

        @Override public boolean cancel() {
            synchronized (this) {
                if (completion.isDone() || cancelled) return false;
                cancelled = true;
            }
            for (Socket socket: sockets) closeQuietly(socket);
            synchronized (this) {
                finishIfDone();
            }
            return true;
        }

        @Override public CompletableFuture<Summary> completion() {
            return completion;
        }
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
            // EL CIERRE ES BEST-EFFORT; EL WORKER TERMINA Y PUBLICA CANCELLED.
        }
    }
}
