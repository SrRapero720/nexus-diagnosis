package com.nexus.diagnosis.nexus;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.net.Json;
import com.nexus.diagnosis.net.ThreadTool;
import com.nexus.diagnosis.nexus.NexusProtocol.Frame;
import com.nexus.diagnosis.nexus.NexusProtocol.Type;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Supplier;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Plano de control Nexus sobre un solo socket UDP por rol. El cliente conserva su puerto efimero para que
 * respuestas y ordenes viajen por el mismo flujo permitido por el firewall; la integridad usa CRC32, no autenticacion.
 */
public final class NexusTransport {
    private static final Marker IT = MarkerManager.getMarker(NexusTransport.class.getSimpleName());
    private static final String GROUP = "239.255.42.99";
    private static final long HELLO_MS = 2_500, HEARTBEAT_MS = 15_000, STALE_MS = 45_000, RETRY_MS = 400;
    private static final long ASSIGN_DEADLINE_MS = 15_000, CONFIG_DEADLINE_MS = 100_000;

    private NexusTransport() {
    }

    /**
     * Identidad anunciada por cada extremo del plano Nexus.
     */
    public record Identity(String host, String ipv4, String mac, boolean hasHelper) {
        public Identity {
            host = clean(host);
            ipv4 = clean(ipv4);
            mac = clean(mac).toLowerCase();
        }

        String json() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("host", host);
            m.put("v4", ipv4);
            m.put("mac", mac);
            m.put("helper", hasHelper);
            return Json.write(m);
        }

        static Identity fromJson(String text) {
            Map<String, Object> m = Json.object(text);
            return m == null ? null : new Identity(Json.str(m, "host"), Json.str(m, "v4"), Json.str(m, "mac"),
                    Json.bool(m, "helper"));
        }
    }

    /**
     * Vista inmutable de un cliente registrado por su sid, nunca por MAC o direccion.
     */
    public record Remote(long sid, String host, String ipv4, String mac, boolean hasHelper, String sourceAddress,
                         int sourcePort, long lastSeen) {
    }

    /**
     * Estado visible del cliente.
     */
    public enum Connection {SEARCHING, CONNECTED, RECONNECTING, STOPPED}

    /**
     * Etapa local de una configuracion recibida.
     */
    public enum Phase {STAGED, APPLYING, APPLIED, REVERTING, REVERTED, FAILED}

    /**
     * Resultado final de una orden fiable del orquestador.
     */
    public record Delivery(long sid, Type request, UUID applyId, boolean ok, String detail) {
    }

    /**
     * Resultado local de aplicar o revertir una asignacion real.
     */
    public record ConfigResult(boolean ok, boolean reverted, String detail) {
    }

    /**
     * Frontera inyectable entre el transporte UDP y la escritura privilegiada del adaptador.
     */
    public interface Configurator {
        ConfigResult apply(Assignment assignment, Runnable rehome, CountDownLatch rehomed);

        ConfigResult revert(Assignment assignment);
    }

    /**
     * Observador del registro y de los ACK del orquestador.
     */
    public interface OrchestratorListener {
        default void registryChanged(List<Remote> devices) {
        }

        default void delivered(Delivery delivery) {
        }
    }

    /**
     * Observador de conexion y asignaciones del cliente.
     */
    public interface ClientListener {
        default void connectionChanged(Connection state, Identity orchestrator, String address) {
        }

        default void assignmentChanged(Assignment assignment, Phase phase, String detail) {
        }
    }

    /**
     * Abre el rol orquestador en el puerto Nexus y se une al grupo multicast de la LAN.
     */
    public static Orchestrator orchestrator(Identity identity, OrchestratorListener listener) throws IOException {
        return new Orchestrator(identity, listener, InetAddress.getByName(GROUP), Settings.NEXUS_PORT);
    }

    /**
     * Abre el rol cliente en un puerto efimero persistente y comienza el descubrimiento multicast/broadcast.
     */
    public static Client client(Supplier<Identity> identity, ClientListener listener, Configurator configurator) throws IOException {
        return new Client(identity, listener, configurator, InetAddress.getByName(GROUP), Settings.NEXUS_PORT);
    }

    /**
     * Socket del orquestador y registro de clientes Nexus.
     */
    public static final class Orchestrator implements AutoCloseable {
        private final Object lock = new Object();
        private final Identity identity;
        private final OrchestratorListener listener;
        private final MulticastSocket socket;
        private final ScheduledExecutorService timer;
        private final Map<Long, Peer> peers = new LinkedHashMap<>();
        private final Map<Long, Pending> pending = new LinkedHashMap<>();
        private long sendSeq;
        private volatile boolean running = true;

        private Orchestrator(Identity identity, OrchestratorListener listener, InetAddress discovery, int port)
                throws IOException {
            this.identity = identity;
            this.listener = listener == null ? new OrchestratorListener() {
            } : listener;
            socket = new MulticastSocket(null);
            socket.setReuseAddress(true);
            socket.bind(new InetSocketAddress(port));
            if (discovery.isMulticastAddress()) joinAll(socket, discovery);
            timer = Executors.newSingleThreadScheduledExecutor(ThreadTool.daemon("nexus-orchestrator-timer"));
            ThreadTool.daemon("nexus-orchestrator-rx").newThread(this::receive).start();
            timer.scheduleAtFixedRate(this::safeTick, 250, 250, TimeUnit.MILLISECONDS);
            LOGGER.warn(IT, "Nexus orchestrator active on UDP {} without authentication; trusted LAN only", port);
        }

        static Orchestrator test(Identity identity, OrchestratorListener listener, InetAddress discovery, int port)
                throws IOException {
            return new Orchestrator(identity, listener, discovery, port);
        }

        /**
         * Copia ordenada del registro actual.
         */
        public List<Remote> devices() {
            synchronized (lock) {
                return snapshots();
            }
        }

        /**
         * Envia y retransmite una asignacion hasta recibir su ACK.
         */
        public boolean assign(Assignment assignment) {
            if (assignment == null) return false;
            return reliable(assignment.deviceSid(), Type.ASSIGN, assignment.id(), assignment.json());
        }

        /**
         * Ordena promover una asignacion staged; en esta fase el cliente confirma dry-run.
         */
        public boolean apply(long sid, UUID applyId) {
            return applyId != null && reliable(sid, Type.APPLY, applyId, "{}");
        }

        /**
         * Reserva el mensaje REVERT para el rollback real de la fase de escritura.
         */
        public boolean revert(long sid, UUID applyId) {
            return applyId != null && reliable(sid, Type.REVERT, applyId, "{}");
        }

        private boolean reliable(long sid, Type type, UUID applyId, String payload) {
            Pending p;
            synchronized (lock) {
                Peer peer = peers.get(sid);
                if (peer == null) return false;
                for (Pending queued: pending.values()) {
                    if (queued.sid != sid) continue;
                    return queued.type == type && same(queued.applyId, applyId);
                }
                long seq = nextSeq();
                Frame frame = new Frame(type, sid, seq, 0, applyId, bytes(payload));
                byte[] encoded;
                try {
                    encoded = NexusProtocol.encode(frame);
                } catch (IllegalArgumentException e) {
                    LOGGER.warn(IT, "Nexus {} payload rejected for sid={}", type, sid, e);
                    return false;
                }
                p = new Pending(sid, type, ackFor(type), applyId, seq, peer.endpoint, encoded,
                        System.currentTimeMillis() + deadline(type));
                p.sent = 1;
                p.nextAt = System.currentTimeMillis() + RETRY_MS;
                pending.put(seq, p);
            }
            sendQuiet(socket, p.data, p.endpoint);
            return true;
        }

        private void receive() {
            byte[] buf = new byte[NexusProtocol.MAX_DATAGRAM_BYTES];
            while (running) {
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                try {
                    socket.receive(packet);
                    Frame frame = NexusProtocol.decode(packet.getData(), packet.getOffset(), packet.getLength());
                    if (frame != null) handle(frame, new InetSocketAddress(packet.getAddress(), packet.getPort()));
                } catch (SocketException e) {
                    if (running) LOGGER.warn(IT, "Nexus orchestrator UDP socket failed", e);
                } catch (IOException | RuntimeException e) {
                    LOGGER.debug(IT, "Nexus orchestrator ignored a bad datagram", e);
                }
            }
        }

        private void handle(Frame frame, InetSocketAddress source) {
            if (frame.sid() <= 0) return;
            if (frame.type() == Type.HELLO) {
                Identity announced = Identity.fromJson(text(frame.payload()));
                if (announced == null) return;
                boolean changed;
                synchronized (lock) {
                    Peer peer = peers.get(frame.sid());
                    if (peer != null && (frame.seq() < peer.lastSeq
                            || frame.seq() == peer.lastSeq && !peer.endpoint.equals(source))) return;
                    changed = peer == null || !peer.endpoint.equals(source) || !peer.identity.equals(announced);
                    if (peer == null) {
                        peer = new Peer(frame.sid(), announced, source);
                        peers.put(frame.sid(), peer);
                    } else {
                        peer.identity = announced;
                        peer.endpoint = source;
                    }
                    for (Pending p: pending.values()) if (p.sid == frame.sid()) p.endpoint = source;
                    if (frame.seq() > peer.lastSeq) peer.lastSeq = frame.seq();
                    peer.lastSeen = System.currentTimeMillis();
                }
                offer(frame.sid(), source);
                if (changed) notifyRegistry();
                return;
            }

            Identity heartbeat = frame.type() == Type.HEARTBEAT ? Identity.fromJson(text(frame.payload())) : null;
            boolean changed = false;
            Peer peer;
            synchronized (lock) {
                peer = peers.get(frame.sid());
                if (peer == null) return;
                if (frame.seq() <= peer.lastSeq) return;
                // EL ENDPOINT SE REHACE CON CADA MENSAJE VALIDO DEL MISMO sid; EL CAMBIO DE IP NO ROMPE LA SESION
                changed = frame.type() == Type.HEARTBEAT || !peer.endpoint.equals(source);
                peer.endpoint = source;
                for (Pending p: pending.values()) if (p.sid == frame.sid()) p.endpoint = source;
                peer.lastSeen = System.currentTimeMillis();
                peer.lastSeq = frame.seq();
                if (heartbeat != null && !peer.identity.equals(heartbeat)) {
                    peer.identity = heartbeat;
                    changed = true;
                }
                if (isAck(frame.type())) {
                    acceptAck(frame, peer);
                    return;
                }
                if (frame.type() == Type.BYE) peers.remove(frame.sid());
            }
            if (changed || frame.type() == Type.BYE) notifyRegistry();
        }

        private void acceptAck(Frame frame, Peer peer) {
            Pending p = pending.get(frame.ack());
            if (p == null || p.sid != frame.sid() || p.ackType != frame.type() || !same(p.applyId, frame.applyId()))
                return;
            pending.remove(frame.ack());
            Map<String, Object> body = Json.object(text(frame.payload()));
            boolean ok = body != null && Json.bool(body, "ok");
            String detail = body == null ? "ACK invalido" : clean(Json.str(body, "detail"));
            notifyDelivery(new Delivery(peer.sid, p.type, p.applyId, ok, detail));
        }

        private void offer(long sid, InetSocketAddress endpoint) {
            sendQuiet(socket, new Frame(Type.OFFER, sid, nextSeq(), 0, null, bytes(identity.json())), endpoint);
        }

        private void tick() {
            long now = System.currentTimeMillis();
            List<Pending> resend = new ArrayList<>();
            List<Delivery> failed = new ArrayList<>();
            boolean changed = false;
            synchronized (lock) {
                var peerIt = peers.values().iterator();
                while (peerIt.hasNext()) {
                    Peer peer = peerIt.next();
                    if (now - peer.lastSeen > STALE_MS) {
                        peerIt.remove();
                        pending.values().removeIf(p -> {
                            if (p.sid != peer.sid) return false;
                            failed.add(new Delivery(p.sid, p.type, p.applyId, false,
                                    "cliente desconectado"));
                            return true;
                        });
                        changed = true;
                    }
                }
                var pendingIt = pending.values().iterator();
                while (pendingIt.hasNext()) {
                    Pending p = pendingIt.next();
                    if (now < p.nextAt) continue;
                    if (now >= p.deadlineAt) {
                        pendingIt.remove();
                        failed.add(new Delivery(p.sid, p.type, p.applyId, false, "sin respuesta"));
                    } else {
                        p.sent++;
                        p.nextAt = now + Math.min(5_000, RETRY_MS << Math.min(4, p.sent - 1));
                        resend.add(p);
                    }
                }
            }
            for (Pending p: resend) sendQuiet(socket, p.data, p.endpoint);
            for (Delivery d: failed) notifyDelivery(d);
            if (changed) notifyRegistry();
        }

        private void safeTick() {
            try {
                tick();
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Nexus orchestrator timer failed", e);
            }
        }

        private void notifyRegistry() {
            try {
                listener.registryChanged(devices());
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Nexus orchestrator registry listener failed", e);
            }
        }

        private void notifyDelivery(Delivery delivery) {
            try {
                listener.delivered(delivery);
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Nexus orchestrator delivery listener failed", e);
            }
        }

        private List<Remote> snapshots() {
            List<Remote> out = new ArrayList<>(peers.size());
            for (Peer p: peers.values()) out.add(p.snapshot());
            out.sort(Comparator.comparing(Remote::host).thenComparingLong(Remote::sid));
            return List.copyOf(out);
        }

        private long nextSeq() {
            synchronized (lock) {
                return ++sendSeq;
            }
        }

        @Override
        public void close() {
            running = false;
            List<Peer> closing;
            synchronized (lock) {
                closing = List.copyOf(peers.values());
            }
            for (Peer peer: closing) {
                sendQuiet(socket, new Frame(Type.BYE, peer.sid, nextSeq(), 0, null, new byte[0]), peer.endpoint);
            }
            timer.shutdownNow();
            socket.close();
            synchronized (lock) {
                peers.clear();
                pending.clear();
            }
            notifyRegistry();
        }
    }

    /**
     * Socket persistente del cliente; conserva el primer orquestador de la sesion y recibe ordenes en tiempo real.
     */
    public static final class Client implements AutoCloseable {
        private final Object lock = new Object();
        private final Supplier<Identity> identity;
        private final ClientListener listener;
        private final Configurator configurator;
        private final List<InetSocketAddress> discovery;
        private final DatagramSocket socket;
        private final ScheduledExecutorService timer;
        private final long sid = ThreadLocalRandom.current().nextLong(1, Long.MAX_VALUE);
        private long sendSeq, lastServerSeq, lastHelloAt, lastHeartbeatAt, lastServerAt, lastRehomeHelloAt;
        private InetSocketAddress lockedServer;
        private Identity orchestrator;
        private Assignment staged, applied;
        private Type activeType;
        private UUID activeId;
        private CountDownLatch rehomeLatch;
        private boolean awaitingRehome;
        private AckResult lastApplyAck, lastRevertAck;
        private volatile Connection state = Connection.SEARCHING;
        private volatile boolean running = true;

        private Client(Supplier<Identity> identity, ClientListener listener, Configurator configurator,
                       InetAddress discovery, int port)
                throws IOException {
            this.identity = identity;
            this.listener = listener == null ? new ClientListener() {
            } : listener;
            this.configurator = configurator == null ? new Configurator() {
                @Override
                public ConfigResult apply(Assignment assignment, Runnable rehome, CountDownLatch rehomed) {
                    return new ConfigResult(false, false, "escritura no configurada");
                }

                @Override
                public ConfigResult revert(Assignment assignment) {
                    return new ConfigResult(false, false, "reversion no configurada");
                }
            } : configurator;
            this.discovery = discoveryTargets(discovery, port);
            socket = new DatagramSocket(null);
            socket.setReuseAddress(false);
            socket.setBroadcast(true);
            socket.bind(new InetSocketAddress(0));
            timer = Executors.newSingleThreadScheduledExecutor(ThreadTool.daemon("nexus-client-timer"));
            ThreadTool.daemon("nexus-client-rx").newThread(this::receive).start();
            timer.scheduleAtFixedRate(this::safeTick, 0, 500, TimeUnit.MILLISECONDS);
            LOGGER.warn(IT, "Nexus client active on UDP {} without authentication; first orchestrator wins",
                    socket.getLocalPort());
        }

        static Client test(Supplier<Identity> identity, ClientListener listener, Configurator configurator,
                           InetAddress discovery, int port)
                throws IOException {
            return new Client(identity, listener, configurator, discovery, port);
        }

        public long sid() {
            return sid;
        }

        public int localPort() {
            return socket.getLocalPort();
        }

        public Connection state() {
            return state;
        }

        public Identity orchestrator() {
            synchronized (lock) {
                return orchestrator;
            }
        }

        public Assignment staged() {
            synchronized (lock) {
                return staged;
            }
        }

        public Assignment applied() {
            synchronized (lock) {
                return applied;
            }
        }

        /**
         * Notifica al orquestador un estado corto del cliente.
         */
        public void state(String value) {
            InetSocketAddress target;
            synchronized (lock) {
                target = lockedServer;
            }
            if (target != null)
                sendQuiet(socket, frame(Type.STATE, null, Json.write(Map.of("state", clean(value)))), target);
        }

        private void tick() {
            long now = System.currentTimeMillis();
            synchronized (lock) {
                if (awaitingRehome && lockedServer != null && now - lastRehomeHelloAt >= HELLO_MS) {
                    lastRehomeHelloAt = now;
                    Frame hello = frame(Type.HELLO, null, currentIdentity().json());
                    sendQuiet(socket, hello, lockedServer);
                    for (InetSocketAddress target: discovery)
                        if (!target.equals(lockedServer)) sendQuiet(socket, hello, target);
                }
                if (lockedServer != null && now - lastServerAt > STALE_MS && state == Connection.CONNECTED) {
                    state = Connection.RECONNECTING;
                    notifyConnection();
                }
                if (state != Connection.CONNECTED && now - lastHelloAt >= HELLO_MS) {
                    lastHelloAt = now;
                    Frame hello = frame(Type.HELLO, null, currentIdentity().json());
                    for (InetSocketAddress target: discovery) sendQuiet(socket, hello, target);
                } else if (state == Connection.CONNECTED && now - lastHeartbeatAt >= HEARTBEAT_MS) {
                    lastHeartbeatAt = now;
                    sendQuiet(socket, frame(Type.HEARTBEAT, null, currentIdentity().json()), lockedServer);
                }
            }
        }

        private void safeTick() {
            try {
                tick();
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Nexus client timer failed", e);
            }
        }

        private void receive() {
            byte[] buf = new byte[NexusProtocol.MAX_DATAGRAM_BYTES];
            while (running) {
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                try {
                    socket.receive(packet);
                    Frame frame = NexusProtocol.decode(packet.getData(), packet.getOffset(), packet.getLength());
                    if (frame != null && frame.sid() == sid)
                        handle(frame, new InetSocketAddress(packet.getAddress(), packet.getPort()));
                } catch (SocketException e) {
                    if (running) LOGGER.warn(IT, "Nexus client UDP socket failed", e);
                } catch (IOException | RuntimeException e) {
                    LOGGER.debug(IT, "Nexus client ignored a bad datagram", e);
                }
            }
        }

        private void handle(Frame frame, InetSocketAddress source) {
            synchronized (lock) {
                if (frame.type() == Type.OFFER) {
                    if (lockedServer != null && !lockedServer.equals(source)) return;
                    Identity offered = Identity.fromJson(text(frame.payload()));
                    if (offered == null || state == Connection.CONNECTED && frame.seq() <= lastServerSeq) return;
                    lockedServer = source;
                    orchestrator = offered;
                    lastServerSeq = frame.seq();
                    lastServerAt = System.currentTimeMillis();
                    state = Connection.CONNECTED;
                    Identity local = awaitingRehome ? currentIdentity() : null;
                    if (awaitingRehome && rehomeLatch != null && staged != null && same(activeId, staged.id())
                            && local != null && staged.ipv4().equals(local.ipv4())) {
                        awaitingRehome = false;
                        rehomeLatch.countDown();
                    }
                    notifyConnection();
                    return;
                }
                if (lockedServer == null || !lockedServer.equals(source)) return;
                lastServerAt = System.currentTimeMillis();

                if (frame.seq() <= lastServerSeq) {
                    repeatAck(frame);
                    return;
                }
                lastServerSeq = frame.seq();
                switch (frame.type()) {
                    case ASSIGN -> assign(frame);
                    case APPLY -> apply(frame);
                    case REVERT -> revert(frame);
                    case BYE -> {
                        state = Connection.RECONNECTING;
                        lastServerAt = 0;
                        notifyConnection();
                    }
                    default -> {
                    }
                }
            }
        }

        private void assign(Frame frame) {
            Assignment incoming = Assignment.fromJson(text(frame.payload()));
            boolean ok = incoming != null && incoming.deviceSid() == sid && same(incoming.id(), frame.applyId());
            if (ok) {
                boolean duplicate = staged != null && same(staged.id(), incoming.id());
                staged = incoming;
                if (!duplicate) notifyAssignment(staged, Phase.STAGED);
            }
            ack(Type.ASSIGN_ACK, frame, ok, ok ? "staged" : "asignacion invalida");
        }

        private void apply(Frame frame) {
            if (lastApplyAck != null && same(lastApplyAck.id, frame.applyId())) {
                ack(Type.APPLY_ACK, frame, lastApplyAck.ok, lastApplyAck.detail);
                return;
            }
            if (activeType != null) return;
            if (staged == null || !same(staged.id(), frame.applyId())) {
                ack(Type.APPLY_ACK, frame, false, "no existe una asignación preparada");
                return;
            }
            Assignment assignment = staged;
            CountDownLatch rehomed = new CountDownLatch(1);
            activeType = Type.APPLY;
            activeId = frame.applyId();
            rehomeLatch = rehomed;
            notifyAssignment(assignment, Phase.APPLYING);
            ThreadTool.daemon("nexus-client-apply").newThread(() -> runApply(frame, assignment, rehomed)).start();
        }

        private void revert(Frame frame) {
            if (lastRevertAck != null && same(lastRevertAck.id, frame.applyId())) {
                ack(Type.REVERT_ACK, frame, lastRevertAck.ok, lastRevertAck.detail);
                return;
            }
            if (activeType != null) return;
            if (applied == null || !same(applied.id(), frame.applyId())) {
                ack(Type.REVERT_ACK, frame, false, "no existe una configuración aplicada");
                return;
            }
            Assignment assignment = applied;
            activeType = Type.REVERT;
            activeId = frame.applyId();
            notifyAssignment(assignment, Phase.REVERTING);
            ThreadTool.daemon("nexus-client-revert").newThread(() -> runRevert(frame, assignment)).start();
        }

        private void repeatAck(Frame frame) {
            switch (frame.type()) {
                case ASSIGN -> ack(Type.ASSIGN_ACK, frame, staged != null && same(staged.id(), frame.applyId()),
                        "duplicado");
                case APPLY -> {
                    if (lastApplyAck != null && same(lastApplyAck.id, frame.applyId()))
                        ack(Type.APPLY_ACK, frame, lastApplyAck.ok, lastApplyAck.detail);
                }
                case REVERT -> {
                    if (lastRevertAck != null && same(lastRevertAck.id, frame.applyId()))
                        ack(Type.REVERT_ACK, frame, lastRevertAck.ok, lastRevertAck.detail);
                }
                default -> {
                }
            }
        }

        private void runApply(Frame request, Assignment assignment, CountDownLatch rehomed) {
            ConfigResult result;
            try {
                result = configurator.apply(assignment, () -> triggerRehome(request.applyId()), rehomed);
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Nexus client apply failed", e);
                result = new ConfigResult(false, false, e.getMessage());
            }
            synchronized (lock) {
                if (activeType != Type.APPLY || !same(activeId, request.applyId())) return;
                awaitingRehome = false;
                rehomeLatch = null;
                activeType = null;
                activeId = null;
                String detail = clean(result.detail());
                if (result.ok()) applied = assignment;
                else if (result.reverted()) applied = null;
                lastApplyAck = new AckResult(request.applyId(), result.ok(), detail);
                ack(Type.APPLY_ACK, request, result.ok(), detail);
                notifyAssignment(assignment, result.ok() ? Phase.APPLIED : result.reverted() ? Phase.REVERTED : Phase.FAILED,
                        detail);
            }
        }

        private void runRevert(Frame request, Assignment assignment) {
            ConfigResult result;
            try {
                result = configurator.revert(assignment);
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Nexus client revert failed", e);
                result = new ConfigResult(false, false, e.getMessage());
            }
            synchronized (lock) {
                if (activeType != Type.REVERT || !same(activeId, request.applyId())) return;
                activeType = null;
                activeId = null;
                String detail = clean(result.detail());
                if (result.ok()) applied = null;
                lastRevertAck = new AckResult(request.applyId(), result.ok(), detail);
                ack(Type.REVERT_ACK, request, result.ok(), detail);
                notifyAssignment(assignment, result.ok() ? Phase.REVERTED : Phase.FAILED, detail);
            }
        }

        private void triggerRehome(UUID applyId) {
            Frame hello;
            InetSocketAddress server;
            synchronized (lock) {
                if (activeType != Type.APPLY || !same(activeId, applyId)) return;
                awaitingRehome = true;
                lastRehomeHelloAt = System.currentTimeMillis();
                server = lockedServer;
                hello = frame(Type.HELLO, null, currentIdentity().json());
            }
            if (server != null) sendQuiet(socket, hello, server);
            for (InetSocketAddress target: discovery) if (!target.equals(server)) sendQuiet(socket, hello, target);
        }

        private void ack(Type type, Frame request, boolean ok, String detail) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("ok", ok);
            body.put("detail", detail);
            sendQuiet(socket, new Frame(type, sid, nextSeq(), request.seq(), request.applyId(), bytes(Json.write(body))),
                    lockedServer);
        }

        private Frame frame(Type type, UUID applyId, String payload) {
            return new Frame(type, sid, nextSeq(), 0, applyId, bytes(payload));
        }

        private long nextSeq() {
            synchronized (lock) {
                return ++sendSeq;
            }
        }

        private Identity currentIdentity() {
            try {
                Identity current = identity.get();
                return current == null ? new Identity("", "", "", false) : current;
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Nexus client identity refresh failed", e);
                return new Identity("", "", "", false);
            }
        }

        private void notifyConnection() {
            String address = lockedServer == null ? "" : lockedServer.getAddress().getHostAddress();
            try {
                listener.connectionChanged(state, orchestrator, address);
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Nexus client connection listener failed", e);
            }
        }

        private void notifyAssignment(Assignment assignment, Phase phase) {
            notifyAssignment(assignment, phase, "");
        }

        private void notifyAssignment(Assignment assignment, Phase phase, String detail) {
            try {
                listener.assignmentChanged(assignment, phase, detail);
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Nexus client assignment listener failed", e);
            }
        }

        @Override
        public void close() {
            running = false;
            InetSocketAddress target;
            synchronized (lock) {
                target = lockedServer;
            }
            if (target != null) sendQuiet(socket, frame(Type.BYE, null, "{}"), target);
            timer.shutdownNow();
            socket.close();
            state = Connection.STOPPED;
            notifyConnection();
        }

        private record AckResult(UUID id, boolean ok, String detail) {
        }
    }

    private static final class Peer {
        private final long sid;
        private Identity identity;
        private InetSocketAddress endpoint;
        private long lastSeq, lastSeen = System.currentTimeMillis();

        private Peer(long sid, Identity identity, InetSocketAddress endpoint) {
            this.sid = sid;
            this.identity = identity;
            this.endpoint = endpoint;
        }

        private Remote snapshot() {
            return new Remote(sid, identity.host(), identity.ipv4(), identity.mac(), identity.hasHelper(),
                    endpoint.getAddress().getHostAddress(), endpoint.getPort(), lastSeen);
        }
    }

    private static final class Pending {
        private final long sid, seq, deadlineAt;
        private final Type type, ackType;
        private final UUID applyId;
        private final byte[] data;
        private InetSocketAddress endpoint;
        private int sent;
        private long nextAt;

        private Pending(long sid, Type type, Type ackType, UUID applyId, long seq, InetSocketAddress endpoint,
                        byte[] data, long deadlineAt) {
            this.sid = sid;
            this.type = type;
            this.ackType = ackType;
            this.applyId = applyId;
            this.seq = seq;
            this.endpoint = endpoint;
            this.data = data;
            this.deadlineAt = deadlineAt;
        }
    }

    private static long deadline(Type type) {
        return type == Type.ASSIGN ? ASSIGN_DEADLINE_MS : CONFIG_DEADLINE_MS;
    }

    private static Type ackFor(Type type) {
        return switch (type) {
            case ASSIGN -> Type.ASSIGN_ACK;
            case APPLY -> Type.APPLY_ACK;
            case REVERT -> Type.REVERT_ACK;
            default -> throw new IllegalArgumentException("mensaje no fiable: " + type);
        };
    }

    private static boolean isAck(Type type) {
        return type == Type.ASSIGN_ACK || type == Type.APPLY_ACK || type == Type.REVERT_ACK;
    }

    private static byte[] bytes(String text) {
        return (text == null ? "" : text).getBytes(StandardCharsets.UTF_8);
    }

    private static String text(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static String clean(String s) {
        return s == null ? "" : s.trim();
    }

    private static boolean same(UUID a, UUID b) {
        return Objects.equals(a, b);
    }

    private static void send(DatagramSocket socket, byte[] data, InetSocketAddress endpoint) throws IOException {
        socket.send(new DatagramPacket(data, data.length, endpoint));
    }

    private static void joinAll(MulticastSocket socket, InetAddress group) {
        try {
            Enumeration<NetworkInterface> all = NetworkInterface.getNetworkInterfaces();
            while (all != null && all.hasMoreElements()) {
                NetworkInterface nic = all.nextElement();
                try {
                    if (nic.isUp() && !nic.isLoopback() && nic.supportsMulticast())
                        socket.joinGroup(new InetSocketAddress(group, 0), nic);
                } catch (IOException | RuntimeException e) {
                    LOGGER.debug(IT, "Could not join Nexus multicast on {}", nic.getName(), e);
                }
            }
        } catch (SocketException e) {
            LOGGER.warn(IT, "Could not enumerate interfaces for Nexus multicast", e);
        }
    }

    private static List<InetSocketAddress> discoveryTargets(InetAddress seed, int port) {
        LinkedHashSet<InetAddress> addresses = new LinkedHashSet<>();
        addresses.add(seed);
        if (seed.isMulticastAddress()) {
            try {
                addresses.add(InetAddress.getByName("255.255.255.255"));
                Enumeration<NetworkInterface> all = NetworkInterface.getNetworkInterfaces();
                while (all != null && all.hasMoreElements()) {
                    NetworkInterface nic = all.nextElement();
                    if (!nic.isUp() || nic.isLoopback()) continue;
                    for (InterfaceAddress address: nic.getInterfaceAddresses()) {
                        if (address.getBroadcast() != null) addresses.add(address.getBroadcast());
                    }
                }
            } catch (IOException | RuntimeException e) {
                LOGGER.debug(IT, "Could not enumerate Nexus broadcast targets", e);
            }
        }
        List<InetSocketAddress> targets = new ArrayList<>(addresses.size());
        for (InetAddress address: addresses) targets.add(new InetSocketAddress(address, port));
        return List.copyOf(targets);
    }

    private static void send(DatagramSocket socket, Frame frame, InetSocketAddress endpoint) throws IOException {
        send(socket, NexusProtocol.encode(frame), endpoint);
    }

    private static void sendQuiet(DatagramSocket socket, byte[] data, InetSocketAddress endpoint) {
        if (endpoint == null) return;
        try {
            send(socket, data, endpoint);
        } catch (IOException e) {
            LOGGER.debug(IT, "Nexus UDP send failed to {}", endpoint, e);
        }
    }

    private static void sendQuiet(DatagramSocket socket, Frame frame, InetSocketAddress endpoint) {
        if (endpoint == null) return;
        try {
            send(socket, frame, endpoint);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(IT, "Nexus UDP send failed to {}", endpoint, e);
        }
    }

}
