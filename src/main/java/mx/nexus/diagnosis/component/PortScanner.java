package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.support.Threads;

import java.io.IOException;
import java.net.*;
import java.util.List;
import java.util.Set;
import java.util.concurrent.*;
import java.util.function.Consumer;
import java.util.function.IntConsumer;

import static mx.nexus.diagnosis.config.NexusConfig.LAN;

/** Escáner TCP cancelable y limitado a un destino IPv4 privado observado u on-link. */
public final class PortScanner implements AutoCloseable {
    public static final int MIN_PORT = 1;
    public static final int MAX_PORT = 65_535;
    public static final int MAX_CONCURRENCY = 64;

    // CUPO DEL ESCANER SOBRE EL ABANICO COMPARTIDO: SUS ESCANEOS SUMAN COMO MUCHO concurrency CONEXIONES EN VUELO
    private final ExecutorService executor;
    private final int concurrency;
    private final SocketFactory socketFactory;
    private final IntConsumer claimedHook;
    private final Set<ScanState> active = ConcurrentHashMap.newKeySet();
    private volatile boolean closed;

    // CREA EL SOCKET DE UNA SONDA; EL CONSTRUCTOR DE PRUEBAS EVITA ACCEDER A LA RED REAL.
    @FunctionalInterface
    interface SocketFactory {
        Socket create();
    }

    /** Lista permitida de IPs observadas y redes directamente conectadas. */
    public record Scope(List<Ip> observed, List<Prefix> onLink, int interfaceIndex) {
        /** Crea un alcance sin interfaz fija. */
        public Scope(List<Ip> observed, List<Prefix> onLink) { this(observed, onLink, -1); }
        /** Copia las listas, las nulas quedan vacías. */
        public Scope {
            observed = observed == null ? List.of() : List.copyOf(observed);
            onLink = onLink == null ? List.of() : List.copyOf(onLink);
        }
    }

    /** Estado de un puerto probado. */
    public enum Status {OPEN, CLOSED, ERROR, CANCELLED}

    /** Resultado de probar un puerto con su estado y latencia en ms. */
    public record Result(Ip address, int port, Status status, long latencyMs) {}

    /** Resumen del barrido con el rango, los puertos iniciados y probados y los conteos por estado. */
    public record Summary(Ip address, int firstPort, int lastPort, int started, int tested, int open,
                          int closed, int errors, boolean cancelled) {}

    public interface Handle extends AutoCloseable {
        boolean cancel();

        CompletableFuture<Summary> completion();

        @Override
        default void close() {
            cancel();
        }
    }

    /** Crea un escáner con la concurrencia máxima. */
    public PortScanner() {
        this(MAX_CONCURRENCY);
    }

    /** Crea un escáner con la concurrencia indicada. */
    public PortScanner(int concurrency) {
        this(concurrency, Socket::new, port -> {});
    }

    PortScanner(int concurrency, SocketFactory socketFactory) {
        this(concurrency, socketFactory, port -> {});
    }

    PortScanner(int concurrency, SocketFactory socketFactory, IntConsumer claimedHook) {
        if (concurrency < 1 || concurrency > MAX_CONCURRENCY)
            throw new IllegalArgumentException("concurrency must be 1..64");
        if (socketFactory == null) throw new NullPointerException("socketFactory");
        if (claimedHook == null) throw new NullPointerException("claimedHook");
        this.socketFactory = socketFactory;
        this.claimedHook = claimedHook;
        this.concurrency = concurrency;
        executor = Threads.fanout(concurrency);
    }

    /** Escanea el rango indicado notificando cada puerto desde un hilo de trabajo. */
    public synchronized Handle scan(Ip address, Scope scope, int firstPort, int lastPort, int timeoutMs,
                                    Consumer<Result> onResult) {
        String reason = validate(address, scope, firstPort, lastPort);
        if (closed) throw new IllegalStateException("port scanner is closed");
        if (reason != null) throw new IllegalArgumentException(reason);
        Diagnostics.Source source = scope.interfaceIndex() > 0
                ? Diagnostics.source(AdapterFacts.capture(), address.inet(), scope.interfaceIndex())
                : Diagnostics.selectedGuid().isBlank() ? null : Diagnostics.requireRoute(address.inet());
        ScanState state = new ScanState(address, source, firstPort, lastPort,
                timeoutMs <= 0 ? LAN.portMs : timeoutMs, onResult);
        active.add(state);
        state.start();
        return state;
    }

    /** Valida sin abrir sockets que el destino pertenece al alcance privado autorizado y devuelve el motivo del rechazo, o null. */
    public static String validate(Ip address, Scope scope, int firstPort, int lastPort) {
        Ip.Scope kind = address == null ? Ip.Scope.UNSPECIFIED : address.scope();
        if (kind == Ip.Scope.UNSPECIFIED || kind == Ip.Scope.MULTICAST || kind == Ip.Scope.LOOPBACK
                || !address.v6() && !kind.internal()) return "se requiere una IPv4 privada o IPv6 unicast observada";
        if (scope == null) return "scope requerido";
        if (firstPort < MIN_PORT || lastPort > MAX_PORT || firstPort > lastPort)
            return "rango de puertos fuera de 1..65535";
        if (scope.observed().stream().anyMatch(address::same)) return null;
        if (address.v6()) return "destino IPv6 no observado en la conexión seleccionada";
        for (Prefix network: scope.onLink()) {
            // SE OMITEN /31 Y /32 (ENLACES PUNTO A PUNTO); LA DIRECCION DE RED Y LA DIFUSION NUNCA SON UN EQUIPO
            if (network == null || network.network().v6() || network.length() <= 0 || network.length() >= 31
                    || !network.network().scope().internal()) continue;
            if (network.contains(address) && !address.same(network.network()) && !address.same(network.last())) return null;
        }
        return "destino IPv4 no observado ni perteneciente al enlace local";
    }

    private void probe(ScanState state, int port) {
        if (state.cancelled()) {
            state.emit(new Result(state.address, port, Status.CANCELLED, 0));
            return;
        }
        Socket socket = null;
        Result result;
        long start = System.nanoTime();
        try {
            socket = socketFactory.create();
            state.track(socket);
            if (state.cancelled()) {
                result = new Result(state.address, port, Status.CANCELLED, 0);
            } else {
                if (state.source != null) socket.bind(new InetSocketAddress(state.source.address(), 0));
                InetAddress target = state.address.zoned(state.source == null ? -1 : state.source.interfaceIndex()).inet();
                socket.connect(new InetSocketAddress(target, port), state.timeoutMs);
                result = new Result(state.address, port, state.cancelled() ? Status.CANCELLED : Status.OPEN,
                        elapsedMs(start));
            }
        } catch (SocketTimeoutException | ConnectException e) {
            result = new Result(state.address, port, state.cancelled() ? Status.CANCELLED : Status.CLOSED,
                    elapsedMs(start));
        } catch (IOException | RuntimeException e) {
            result = new Result(state.address, port, state.cancelled() ? Status.CANCELLED : Status.ERROR,
                    elapsedMs(start));
        } finally {
            if (socket != null) {
                state.sockets.remove(socket);
                closeQuietly(socket);
            }
        }
        state.emit(result);
    }

    private static long elapsedMs(long start) {
        return Math.max(0, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start));
    }

    @Override
    public void close() {
        List<ScanState> scans;
        synchronized (this) {
            if (closed) return;
            closed = true;
            scans = List.copyOf(active);
        }
        for (ScanState scan: scans) scan.cancel();
        // LOS TRABAJADORES EN COLA DEBEN EJECUTAR SU FINALLY PARA COMPLETAR CADA ESCANEO CANCELADO.
        executor.shutdown();
    }

    private final class ScanState implements Handle {
        private final Ip address;
        private final Diagnostics.Source source;
        private final long selection = Diagnostics.selectionEpoch();
        private final int firstPort, lastPort, timeoutMs;
        private final Consumer<Result> onResult;
        private final CompletableFuture<Summary> completion = new CompletableFuture<>();
        private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();
        private int nextPort, workers, started, tested, open, closedPorts, errors;
        private boolean launching = true;
        private volatile boolean cancelled;

        private ScanState(Ip address, Diagnostics.Source source, int firstPort, int lastPort, int timeoutMs, Consumer<Result> onResult) {
            this.address = address;
            this.source = source;
            this.firstPort = firstPort;
            this.lastPort = lastPort;
            this.nextPort = firstPort;
            this.timeoutMs = timeoutMs;
            this.onResult = onResult;
        }

        private void start() {
            int requested = Math.min(lastPort - firstPort + 1, concurrency);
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
                        cancelled = true;
                    }
                    break;
                }
            }
            synchronized (this) {
                launching = false;
                finishIfDone();
            }
        }

        private void worker() {
            try {
                while (true) {
                    if (selection != Diagnostics.selectionEpoch()) { cancel(); return; }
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

        private boolean cancelled() {
            return cancelled;
        }

        private void track(Socket socket) {
            sockets.add(socket);
            if (cancelled) closeQuietly(socket);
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

        @Override
        public boolean cancel() {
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

        @Override
        public CompletableFuture<Summary> completion() {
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
