package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.NatResult.Classic;
import mx.nexus.diagnosis.data.NatResult.Filtering;
import mx.nexus.diagnosis.data.NatResult.Gaming;
import mx.nexus.diagnosis.data.NatResult.Hairpin;
import mx.nexus.diagnosis.data.NatResult.Mapping;
import mx.nexus.diagnosis.data.State;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.net.StandardProtocolFamily;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

/**
 * Clasificación del NAT según RFC 5780 con servidores STUN públicos: mapeo, filtrado y hairpinning medidos con
 * sockets UDP no conectados atados al origen de la interfaz de pruebas. Solo lee respuestas STUN, no cambia nada.
 */
public final class NatBehavior {
    private static final Marker IT = MarkerManager.getMarker(NatBehavior.class.getSimpleName());
    // STUN (RFC 5389, RFC 5780 Y RFC 3489): TIPOS DE MENSAJE, COOKIE Y ATRIBUTOS QUE SE LEEN
    private static final int MAGIC_COOKIE = 0x2112A442;
    private static final int BINDING_REQUEST = 0x0001, BINDING_SUCCESS = 0x0101, BINDING_ERROR = 0x0111;
    private static final int MAPPED_ADDRESS = 0x0001, CHANGE_REQUEST = 0x0003, SOURCE_ADDRESS = 0x0004, CHANGED_ADDRESS = 0x0005,
            XOR_MAPPED_ADDRESS = 0x0020, XOR_MAPPED_DRAFT = 0x8020, RESPONSE_ORIGIN = 0x802B, OTHER_ADDRESS = 0x802C;
    // CHANGE-REQUEST: LA BANDERA A (0x04) PIDE RESPONDER DESDE LA OTRA IP Y LA B (0x02) DESDE EL OTRO PUERTO
    private static final int CHANGE_IP = 0x04, CHANGE_PORT = 0x02;
    // RFC 5780: NO MAS DE DIEZ TRANSACCIONES NUEVAS POR SEGUNDO, RFC 5389: RTO INICIAL DE 500 MS QUE SE DUPLICA
    private static final long PACE_NS = 100_000_000L, RTO_NS = 500_000_000L;
    private static final int PACKET_BYTES = 2_048, MAX_ATTRIBUTES = 64, FALLBACK_SERVERS = 3;
    private static final SecureRandom RANDOM = new SecureRandom();

    private NatBehavior() {}

    // SERVIDOR CON NOMBRE VISIBLE, HOST CONFIGURADO Y DIRECCION YA RESUELTA
    record Target(String name, String host, InetSocketAddress address) {}

    // RESPUESTA STUN: MAPEO PUBLICO, DIRECCION ALTERNA DEL SERVIDOR, ORIGEN DECLARADO, QUIEN LA ENVIO Y SI FUE ERROR
    record Reply(InetSocketAddress mapped, InetSocketAddress other, InetSocketAddress origin, InetSocketAddress from, boolean error) {}

    // DATAGRAMA RECIBIDO CON SU REMITENTE
    record Datagram(InetSocketAddress from, byte[] data) {}

    /**
     * Mide el NAT de la interfaz de pruebas con los servidores de {@link Endpoint#STUN_NAT}, verificando en cada medición
     * que anuncien otra IP. {@code timeoutMs} acota cada transacción STUN. Bloquea: llamar desde un hilo de fondo.
     */
    public static NatResult measure(int timeoutMs) {
        if (timeoutMs < 100 || timeoutMs > 30_000) throw new IllegalArgumentException("STUN timeout must be 100..30000 ms");
        final long epoch = Diagnostics.selectionEpoch();
        final List<Target> servers = resolve(Endpoint.STUN_NAT, Math.max(timeoutMs, TIMEOUTS.dnsMs));
        if (servers.isEmpty()) return unmeasured("No se pudieron resolver los servidores STUN. Revisa el DNS.");
        final Diagnostics.Source source;
        try {
            source = Diagnostics.requireRoute(servers.getFirst().address().getAddress());
        } catch (IllegalArgumentException unavailable) {
            return unmeasured(unavailable.getMessage());
        }
        final NatResult result = measure(Ip.of(source.address()), servers, timeoutMs);
        if (epoch != Diagnostics.selectionEpoch()) return unmeasured("La interfaz de pruebas cambió durante la medición.");
        LOGGER.debug(IT, "NAT {} / {} ({}) via {}", result.mapping(), result.filtering(), result.gaming(), result.server());
        return result;
    }

    // SECUENCIA DE RFC 5780 CON SERVIDORES YA RESUELTOS, LAS PRUEBAS LA LLAMAN CON SERVIDORES LOCALES
    static NatResult measure(Ip source, List<Target> servers, int timeoutMs) {
        final long[] pace = {0};
        try (Flow primary = new Flow(source, 0)) {
            final InetSocketAddress local = primary.local();
            final Ip localIp = source != null ? source : Ip.of(local.getAddress());
            // TEST I CONTRA TODOS: EL PRIMERO DE LA LISTA CON OTRA IP DISTINTA (RFC 5780) DIRIGE EL RESTO DE LA PRUEBA
            final Map<Target, Reply> survey = exchange(primary, servers, 0, timeoutMs, pace);
            Target full = null, reflector = null;
            for (final Target server: servers) {
                final Reply reply = survey.get(server);
                if (reply == null || reply.error() || reply.mapped() == null) continue;
                if (reflector == null) reflector = server;
                if (alternate(server.address(), reply.other())) {
                    full = server;
                    break;
                }
            }
            if (reflector == null) return new NatResult(Mapping.UNKNOWN, Filtering.UNKNOWN, Hairpin.UNKNOWN, Classic.UNKNOWN,
                    Gaming.UNKNOWN, localIp, local.getPort(), null, 0, false, true, "", State.BAD,
                    "Ningún servidor STUN respondió por UDP. El router o un firewall podrían bloquear UDP, lo que afecta juegos y llamadas.", System.currentTimeMillis());
            final Reply first = survey.get(full != null ? full : reflector);
            final boolean direct = first.mapped().getPort() == local.getPort() && localIp != null
                    && localIp.same(Ip.of(first.mapped().getAddress()));
            // MAPEO: LA MISMA PAREJA PUBLICA HACIA LA IP ALTERNA (TEST II) Y HACIA IP Y PUERTO ALTERNOS (TEST III)
            Mapping mapping = direct ? Mapping.NONE : Mapping.UNKNOWN;
            if (full != null && !direct) {
                final InetSocketAddress other = first.other();
                final Target sideways = new Target(full.name(), full.host(),
                        new InetSocketAddress(other.getAddress(), full.address().getPort()));
                final Reply second = exchange(primary, List.of(sideways), 0, timeoutMs, pace).get(sideways);
                if (second != null && second.mapped() != null) {
                    if (second.mapped().equals(first.mapped())) mapping = Mapping.ENDPOINT_INDEPENDENT;
                    else {
                        final Target diagonal = new Target(full.name(), full.host(), other);
                        final Reply third = exchange(primary, List.of(diagonal), 0, timeoutMs, pace).get(diagonal);
                        mapping = third == null || third.mapped() == null ? Mapping.DEPENDENT
                                : third.mapped().equals(second.mapped()) ? Mapping.ADDRESS_DEPENDENT : Mapping.ADDRESS_PORT_DEPENDENT;
                    }
                }
            }
            final Filtering filtering = full == null ? Filtering.UNKNOWN : filtering(source, full, servers, timeoutMs, pace);
            final boolean symmetric = mapping == Mapping.ADDRESS_DEPENDENT || mapping == Mapping.ADDRESS_PORT_DEPENDENT
                    || mapping == Mapping.DEPENDENT;
            final Hairpin hairpin = direct ? Hairpin.UNKNOWN : hairpin(source, full != null ? full : reflector, symmetric, timeoutMs, pace);
            return classify(mapping, filtering, hairpin, localIp, local.getPort(), first.mapped(), full == null ? "" : full.name());
        } catch (InterruptedIOException interrupted) {
            Thread.currentThread().interrupt();
            return unmeasured("La medición del NAT se canceló.");
        } catch (IOException | RuntimeException failure) {
            LOGGER.debug(IT, "NAT measurement failed", failure);
            return unmeasured("No se pudo completar la prueba UDP: " + failure.getMessage());
        }
    }

    // FILTRADO (RFC 5780 4.4) EN UN SOCKET NUEVO QUE SOLO HABLO CON EL SERVIDOR: RESPUESTA DESDE OTRA IP Y PUERTO = SIN
    // FILTRO, DESDE OTRO PUERTO = FILTRO POR DIRECCION, SILENCIO EN UN SERVIDOR QUE SI CAMBIA DE PUERTO = POR PUERTO
    private static Filtering filtering(Ip source, Target full, List<Target> servers, int timeoutMs, long[] pace) throws IOException {
        try (Flow flow = new Flow(source, 0)) {
            final Reply binding = exchange(flow, List.of(full), 0, timeoutMs, pace).get(full);
            if (binding == null || binding.error()) return Filtering.UNKNOWN;
            final Reply changed = exchange(flow, List.of(full), CHANGE_IP | CHANGE_PORT, timeoutMs, pace).get(full);
            if (changed != null) return !changed.error() && !changed.from().getAddress().equals(full.address().getAddress())
                    ? Filtering.ENDPOINT_INDEPENDENT : Filtering.UNKNOWN;
            final Reply port = exchange(flow, List.of(full), CHANGE_PORT, timeoutMs, pace).get(full);
            if (port != null && !port.error() && changedPort(full.address(), port.from())) return Filtering.ADDRESS_DEPENDENT;
        }
        // ALGUNOS SERVIDORES CON OTRA IP IGNORAN EL CAMBIO SOLO DE PUERTO: SE CONFIRMA CON OTROS, CADA UNO EN SU SOCKET
        int attempts = 0;
        for (final Target server: servers) {
            if (server.equals(full)) continue;
            if (attempts++ >= FALLBACK_SERVERS) break;
            try (Flow flow = new Flow(source, 0)) {
                final Reply binding = exchange(flow, List.of(server), 0, timeoutMs, pace).get(server);
                if (binding == null || binding.error()) continue;
                final Reply port = exchange(flow, List.of(server), CHANGE_PORT, timeoutMs, pace).get(server);
                if (port != null && !port.error() && changedPort(server.address(), port.from())) return Filtering.ADDRESS_DEPENDENT;
                final InetSocketAddress other = binding.other();
                // UN SERVIDOR CUYA DIRECCION ALTERNA SOLO CAMBIA EL PUERTO SI RESPONDE A ESTE CAMBIO: SU SILENCIO ES DEL NAT
                if (port == null && other != null && other.getAddress().equals(server.address().getAddress())
                        && other.getPort() != server.address().getPort()) return Filtering.ADDRESS_PORT_DEPENDENT;
            }
        }
        return Filtering.DEPENDENT;
    }

    // HAIRPINNING (RFC 5780 4.5): DOS SOCKETS OBTIENEN SU MAPEO Y CADA UNO ESCRIBE A LA IP PUBLICA DEL OTRO. EL PRIMER ENVIO
    // ABRE EL FILTRO DEL SEGUNDO SENTIDO, ASI QUE LLEGAR EN CUALQUIERA PRUEBA QUE EL NAT DEVUELVE EL TRAFICO A LA LAN
    private static Hairpin hairpin(Ip source, Target server, boolean symmetric, int timeoutMs, long[] pace) throws IOException {
        try (Flow one = new Flow(source, 0); Flow two = new Flow(source, 0)) {
            final Reply first = exchange(one, List.of(server), 0, timeoutMs, pace).get(server);
            final Reply second = exchange(two, List.of(server), 0, timeoutMs, pace).get(server);
            if (first == null || second == null || first.mapped() == null || second.mapped() == null) return Hairpin.UNKNOWN;
            final byte[] toTwo = new byte[12], toOne = new byte[12];
            RANDOM.nextBytes(toTwo);
            RANDOM.nextBytes(toOne);
            try {
                one.send(request(toTwo, 0), second.mapped());
                two.send(request(toOne, 0), first.mapped());
            } catch (IOException unroutable) {
                return Hairpin.UNKNOWN;
            }
            final long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
            while (System.nanoTime() < deadline) {
                final long slice = Math.min(deadline, System.nanoTime() + 25_000_000L);
                final Datagram atTwo = two.receive(slice), atOne = one.receive(System.nanoTime());
                if (atTwo != null && carries(atTwo.data(), toTwo) || atOne != null && carries(atOne.data(), toOne)) return Hairpin.SUPPORTED;
            }
            // CON MAPEO SIMETRICO EL PUERTO HACIA EL OTRO SOCKET ES NUEVO Y SU FILTRO LO DESCARTA: NO PRUEBA AUSENCIA
            return symmetric ? Hairpin.UNKNOWN : Hairpin.UNSUPPORTED;
        }
    }

    // EL DATAGRAMA ES NUESTRO ENVIO DE HAIRPIN: CABECERA STUN COMPLETA (20 BYTES) CON ESA TRANSACCION EN LOS BYTES 8 A 19.
    // CUALQUIER EQUIPO PUEDE ESCRIBIR A ESTOS SOCKETS: UN DATAGRAMA CORTO NUNCA DEBE ABORTAR LA MEDICION
    static boolean carries(final byte[] data, final byte[] transaction) {
        return data.length >= 20 && Arrays.equals(transaction, 0, 12, data, 8, 20);
    }

    // NOMBRE CLASICO, ETIQUETA DE CONSOLA, VEREDICTO Y TEXTO A PARTIR DE LO MEDIDO, PURA PARA PROBARLA SIN RED
    static NatResult classify(Mapping mapping, Filtering filtering, Hairpin hairpin, Ip localIp, int localPort,
                              InetSocketAddress mapped, String server) {
        final Classic classic = switch (mapping) {
            case NONE -> switch (filtering) {
                case ENDPOINT_INDEPENDENT -> Classic.OPEN;
                case UNKNOWN -> Classic.UNKNOWN;
                default -> Classic.FIREWALL;
            };
            case ENDPOINT_INDEPENDENT -> switch (filtering) {
                case ENDPOINT_INDEPENDENT -> Classic.FULL_CONE;
                case ADDRESS_PORT_DEPENDENT -> Classic.PORT_RESTRICTED_CONE;
                case ADDRESS_DEPENDENT, DEPENDENT -> Classic.RESTRICTED_CONE;
                case UNKNOWN -> Classic.UNKNOWN;
            };
            case ADDRESS_DEPENDENT, ADDRESS_PORT_DEPENDENT, DEPENDENT -> Classic.SYMMETRIC;
            case UNKNOWN -> Classic.UNKNOWN;
        };
        final Gaming gaming = switch (classic) {
            case OPEN, FULL_CONE -> Gaming.OPEN;
            case RESTRICTED_CONE, PORT_RESTRICTED_CONE, FIREWALL -> Gaming.MODERATE;
            case SYMMETRIC -> Gaming.STRICT;
            case UNKNOWN -> Gaming.UNKNOWN;
        };
        final Ip publicIp = mapped == null ? null : Ip.of(mapped.getAddress());
        final boolean cgnat = publicIp != null && publicIp.scope() == Ip.Scope.SHARED;
        State state = switch (gaming) {
            case OPEN -> State.GOOD;
            case MODERATE -> State.AMBER;
            case STRICT -> State.BAD;
            case UNKNOWN -> State.NEUTRAL;
        };
        if (cgnat) state = State.worst(false, state, State.AMBER);
        final StringBuilder summary = new StringBuilder();
        if (gaming != Gaming.UNKNOWN) summary.append("NAT ").append(gaming.label()).append(" (").append(classic.label()).append("). ");
        summary.append(switch (gaming) {
            case OPEN -> "Otros equipos pueden iniciar conexiones UDP hacia ti: juegos en línea y llamadas funcionan sin restricciones.";
            case MODERATE -> "Las conexiones entre jugadores funcionan con la mayoría, pero fallan con quienes tienen NAT estricta. "
                    + "Abrir puertos o activar UPnP lo mejora.";
            case STRICT -> "El router cambia el puerto público según el destino: las conexiones directas entre jugadores y algunas "
                    + "llamadas fallan y necesitan un servidor intermedio.";
            case UNKNOWN -> mapping == Mapping.UNKNOWN
                    ? "Ningún servidor STUN con dirección alterna (RFC 5780) respondió. Solo se obtuvo la IP pública."
                    : "No se pudo medir el filtrado del NAT.";
        });
        if (cgnat) summary.append(" Tu IP pública es compartida por el operador (CGNAT): abrir puertos en tu router no tiene efecto.");
        if (hairpin == Hairpin.UNSUPPORTED)
            summary.append(" El router no permite alcanzar tu propia IP pública desde la red local (sin hairpinning).");
        return new NatResult(mapping, filtering, hairpin, classic, gaming, localIp, localPort, publicIp,
                mapped == null ? 0 : mapped.getPort(), cgnat, false, server, state, summary.toString(), System.currentTimeMillis());
    }

    private static NatResult unmeasured(String reason) {
        return new NatResult(Mapping.UNKNOWN, Filtering.UNKNOWN, Hairpin.UNKNOWN, Classic.UNKNOWN, Gaming.UNKNOWN, null, 0,
                null, 0, false, false, "", State.NEUTRAL, reason, System.currentTimeMillis());
    }

    // TRANSACCIONES STUN EN PARALELO DESDE UN SOCKET: UNA NUEVA CADA 100 MS, REENVIO A LOS 500 MS Y AL DOBLE MIENTRAS QUEDE
    // PLAZO, Y CADA RESPUESTA SE ACEPTA SOLO CON SU TRANSACCION. CON CHANGE-REQUEST LLEGA DESDE OTRA IP O PUERTO
    private static Map<Target, Reply> exchange(Flow flow, List<Target> servers, int change, int timeoutMs, long[] pace)
            throws IOException {
        final Map<Target, byte[]> pending = new LinkedHashMap<>();
        final Map<Target, Reply> replies = new HashMap<>();
        long deadline = Long.MAX_VALUE, resend = Long.MAX_VALUE, rto = RTO_NS;
        int index = 0;
        while (true) {
            final long now = System.nanoTime();
            if (index < servers.size() && now >= pace[0] + PACE_NS) {
                final byte[] transaction = new byte[12];
                RANDOM.nextBytes(transaction);
                final Target server = servers.get(index++);
                pending.put(server, transaction);
                flow.send(request(transaction, change), server.address());
                pace[0] = now;
                if (index == servers.size()) {
                    deadline = now + timeoutMs * 1_000_000L;
                    resend = now + rto;
                }
            }
            if (index == servers.size()) {
                if (pending.isEmpty() || now >= deadline) break;
                if (now >= resend) {
                    for (final Map.Entry<Target, byte[]> entry: pending.entrySet())
                        flow.send(request(entry.getValue(), change), entry.getKey().address());
                    rto *= 2;
                    resend = now + rto;
                }
            }
            final Datagram datagram = flow.receive(index < servers.size() ? pace[0] + PACE_NS : Math.min(resend, deadline));
            if (datagram == null) continue;
            for (final var iterator = pending.entrySet().iterator(); iterator.hasNext(); ) {
                final Map.Entry<Target, byte[]> entry = iterator.next();
                final Reply reply = parse(datagram.data(), entry.getValue(), datagram.from());
                if (reply == null) continue;
                replies.put(entry.getKey(), reply);
                iterator.remove();
                break;
            }
        }
        return replies;
    }

    // BINDING REQUEST: CABECERA DE 20 BYTES (TIPO, LONGITUD, COOKIE, TRANSACCION) Y CHANGE-REQUEST OPCIONAL
    static byte[] request(byte[] transaction, int change) {
        final ByteBuffer packet = ByteBuffer.allocate(change == 0 ? 20 : 28).order(ByteOrder.BIG_ENDIAN)
                .putShort((short) BINDING_REQUEST).putShort((short) (change == 0 ? 0 : 8)).putInt(MAGIC_COOKIE).put(transaction);
        if (change != 0) packet.putShort((short) CHANGE_REQUEST).putShort((short) 4).putInt(change);
        return packet.array();
    }

    // RESPUESTA EXACTA A LA TRANSACCION. PREFIERE XOR-MAPPED (NINGUN ALG LO REESCRIBE) SOBRE MAPPED DE RFC 3489 Y
    // OTHER-ADDRESS SOBRE CHANGED-ADDRESS, SOLO IPV4
    static Reply parse(byte[] packet, byte[] transaction, InetSocketAddress from) {
        if (packet == null || packet.length < 20 || transaction == null || transaction.length != 12) return null;
        final ByteBuffer header = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN);
        final int type = header.getShort(0) & 0xFFFF, length = header.getShort(2) & 0xFFFF;
        if (type != BINDING_SUCCESS && type != BINDING_ERROR || header.getInt(4) != MAGIC_COOKIE
                || !Arrays.equals(transaction, 0, 12, packet, 8, 20) || length > packet.length - 20 || (length & 3) != 0) return null;
        InetSocketAddress xor = null, plain = null, other = null, changed = null, origin = null, legacy = null;
        int offset = 20, attributes = 0;
        final int end = 20 + length;
        while (offset + 4 <= end && attributes++ < MAX_ATTRIBUTES) {
            final int attribute = header.getShort(offset) & 0xFFFF, size = header.getShort(offset + 2) & 0xFFFF;
            offset += 4;
            if (((size + 3) & ~3) > end - offset) return null;
            switch (attribute) {
                case XOR_MAPPED_ADDRESS, XOR_MAPPED_DRAFT -> xor = address(header, offset, size, true);
                case MAPPED_ADDRESS -> plain = address(header, offset, size, false);
                case OTHER_ADDRESS -> other = address(header, offset, size, false);
                case CHANGED_ADDRESS -> changed = address(header, offset, size, false);
                case RESPONSE_ORIGIN -> origin = address(header, offset, size, false);
                case SOURCE_ADDRESS -> legacy = address(header, offset, size, false);
                default -> {}
            }
            offset += (size + 3) & ~3;
        }
        return new Reply(xor != null ? xor : plain, other != null ? other : changed, origin != null ? origin : legacy, from,
                type == BINDING_ERROR);
    }

    // DIRECCION STUN: RESERVADO, FAMILIA (1 = IPV4), PUERTO E IPV4, LA VARIANTE XOR APLICA LA COOKIE A PUERTO Y DIRECCION
    private static InetSocketAddress address(ByteBuffer packet, int offset, int size, boolean xor) {
        if (size != 8 || packet.get(offset + 1) != 1) return null;
        final int port = (packet.getShort(offset + 2) & 0xFFFF) ^ (xor ? MAGIC_COOKIE >>> 16 : 0);
        final Ip ip = Ip.v4((packet.getInt(offset + 4) ^ (xor ? MAGIC_COOKIE : 0)) & 0xFFFF_FFFFL);
        return port == 0 || ip.scope() == Ip.Scope.UNSPECIFIED ? null : new InetSocketAddress(ip.inet(), port);
    }

    // OTRA IP ES LA UNICA QUE DISTINGUE MAPEO POR DIRECCION, UN SERVIDOR PUBLICO QUE ANUNCIA UNA PRIVADA ESTA MAL CONFIGURADO
    private static boolean alternate(InetSocketAddress server, InetSocketAddress other) {
        if (other == null || other.getAddress().equals(server.getAddress())) return false;
        return !Ip.of(server.getAddress()).global() || Ip.of(other.getAddress()).global();
    }

    private static boolean changedPort(InetSocketAddress server, InetSocketAddress from) {
        return from.getAddress().equals(server.getAddress()) && from.getPort() != server.getPort();
    }

    // CADA DESTINO A SU PRIMERA IPV4 PUBLICA, EN PARALELO EN LA VISTA DNS ACOTADA, LO QUE NO TERMINA A TIEMPO SE OMITE
    static List<Target> resolve(List<Endpoint> endpoints, long timeoutMs) {
        final Map<Endpoint, Future<InetAddress>> lookups = new LinkedHashMap<>();
        final List<Target> out = new ArrayList<>();
        final long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
        try {
            for (final Endpoint endpoint: endpoints) {
                try { lookups.put(endpoint, DnsCheck.lookup(() -> DnsCheck.resolve(endpoint.host(), false))); }
                catch (RejectedExecutionException busy) { /* LA VISTA DNS LLENA SOLO DEJA FUERA ESE DESTINO. */ }
            }
            for (final Map.Entry<Endpoint, Future<InetAddress>> lookup: lookups.entrySet()) {
                try {
                    final InetAddress address = lookup.getValue().get(Math.max(1, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())),
                            TimeUnit.MILLISECONDS);
                    if (address instanceof Inet4Address && Ip.of(address).global())
                        out.add(new Target(lookup.getKey().name(), lookup.getKey().host(),
                                new InetSocketAddress(address, lookup.getKey().port())));
                } catch (ExecutionException | TimeoutException skipped) { /* UN DESTINO SIN DNS NO INVALIDA A LOS DEMAS. */ }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } finally {
            for (final Future<InetAddress> lookup: lookups.values()) lookup.cancel(true);
        }
        return List.copyOf(out);
    }

    // SOCKET UDP NO CONECTADO ATADO AL ORIGEN: RECIBE DE CUALQUIER IP O PUERTO DEL SERVIDOR (CAMBIO DE IP O PUERTO)
    static final class Flow implements AutoCloseable {
        private final DatagramChannel channel;
        private final Selector selector;
        private final ByteBuffer buffer = ByteBuffer.allocate(PACKET_BYTES);

        Flow(Ip source, int port) throws IOException {
            this.channel = DatagramChannel.open(StandardProtocolFamily.INET);
            Selector opened = null;
            try {
                this.channel.bind(new InetSocketAddress(source == null ? null : source.inet(), port));
                this.channel.configureBlocking(false);
                opened = Selector.open();
                this.channel.register(opened, SelectionKey.OP_READ);
            } catch (IOException | RuntimeException failure) {
                if (opened != null) try { opened.close(); } catch (IOException ignored) {}
                this.channel.close();
                throw failure;
            }
            this.selector = opened;
        }

        InetSocketAddress local() throws IOException {
            return (InetSocketAddress) this.channel.getLocalAddress();
        }

        void send(byte[] packet, InetSocketAddress target) throws IOException {
            this.channel.send(ByteBuffer.wrap(packet), target);
        }

        // PRIMER DATAGRAMA ANTES DE deadline (nanoTime), null SI VENCE. LA INTERRUPCION DEL HILO CORTA LA ESPERA
        Datagram receive(long deadline) throws IOException {
            while (true) {
                if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("UDP probe interrupted");
                this.buffer.clear();
                try {
                    if (this.channel.receive(this.buffer) instanceof InetSocketAddress from)
                        return new Datagram(from, Arrays.copyOf(this.buffer.array(), this.buffer.position()));
                } catch (PortUnreachableException unreachable) { /* UN ICMP DE UN DESTINO SILENCIOSO NO CIERRA LA SONDA. */ }
                final long remaining = deadline - System.nanoTime();
                if (remaining <= 0) return null;
                this.selector.select(Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining)));
                this.selector.selectedKeys().clear();
            }
        }

        @Override
        public void close() {
            try { this.selector.close(); } catch (IOException ignored) {}
            try { this.channel.close(); } catch (IOException ignored) {}
        }
    }
}
