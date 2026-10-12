package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.net.*;
import java.util.*;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

// DESCUBRE ANUNCIOS ADB POR MDNS SIN ABRIR UNA SESION ADB NI CONTACTAR LOS PUERTOS ANUNCIADOS. LAS CONSULTAS
// USAN RESPUESTA UNICAST (QU) Y SE ATAN A UNA DIRECCION CONCRETA DEL ADAPTADOR PARA NO MEZCLAR SEGMENTOS LOCALES.
public final class AdbDiscovery {
    private static final Marker IT = MarkerManager.getMarker(AdbDiscovery.class.getSimpleName());
    private static final int MAX_RESPONSES = 64, MAX_DATAGRAM = 4096, POLL_MS = 40;
    private static final String TLS_CONNECT = "_adb-tls-connect._tcp.local.";
    private static final String TLS_PAIRING = "_adb-tls-pairing._tcp.local.";
    private static final String LEGACY = "_adb._tcp.local.";
    private static final List<String> SERVICES = List.of(TLS_CONNECT, TLS_PAIRING, LEGACY);

    private AdbDiscovery() {}

    // EVIDENCIA ANUNCIADA POR UN DISPOSITIVO ADB; SUS METADATOS PROCEDEN DE LA RED Y NO SON CONFIABLES.
    public record Evidence(List<Ip> addresses, String model, String name, boolean connect, boolean pairing,
                           boolean legacy) {
        public Evidence {
            // LAS DIRECCIONES ANUNCIADAS SE COMPARAN SIN ZONA; UN GRUPO O 0.0.0.0 NUNCA IDENTIFICA AL EQUIPO
            addresses = addresses == null ? List.of() : addresses.stream().filter(ip -> ip != null
                    && ip.scope() != Ip.Scope.UNSPECIFIED && ip.scope() != Ip.Scope.MULTICAST).map(Ip::unzoned).distinct().toList();
            model = sanitize(model);
            name = sanitize(name);
        }

        // CUALQUIER SERVICIO ADB ANUNCIADO IDENTIFICA UN ANDROID PROBABLE, NUNCA UNA SESION AUTENTICADA.
        public boolean android() {
            return connect || pairing || legacy;
        }
    }

    // CONSULTA LOS SERVICIOS ADB PUBLICADOS EN EL ENLACE DEL ADAPTADOR. NO EJECUTA ADB, NO ABRE TCP, NO
    // EMPAREJA Y NO GENERA CREDENCIALES. EL PLAZO CUBRE LA VENTANA COMPLETA DE RECEPCION EN TODOS LOS SOCKETS CREADOS.
    public static List<Evidence> discover(Adapter adapter, int timeoutMs) {
        if (timeoutMs < 100 || timeoutMs > 2000) throw new IllegalArgumentException("timeout must be 100..2000 ms");
        if (adapter == null) throw new IllegalArgumentException("adapter is required");

        Collector collector = new Collector();
        List<Probe> sockets = new ArrayList<>(2);
        try {
            AssignedIp origin = adapter.source(Endpoint.MDNS_V4.ip());
            InetAddress v4 = origin == null ? null : origin.ip().inet();
            if (v4 != null) open(sockets, v4, Endpoint.MDNS_V4.ip().inet());
            // IPV6 mDNS VIAJA AL GRUPO ff02::fb DEL ENLACE: ORIGEN Y GRUPO LLEVAN LA ZONA DE LA INTERFAZ
            int scope = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : adapter.ifIndex();
            InetAddress v6 = scope <= 0 ? null : adapter.unicastV6().stream().map(AssignedIp::ip)
                    .filter(ip -> ip.scope() != Ip.Scope.UNSPECIFIED && ip.scope() != Ip.Scope.MULTICAST)
                    .findFirst().map(ip -> ip.zoned(scope).inet()).orElse(null);
            if (v6 != null) open(sockets, v6, Endpoint.MDNS_V6.ip().zoned(scope).inet());
            if (sockets.isEmpty()) return List.of();

            for (Probe socket: sockets) for (String service: SERVICES) send(socket, service);
            long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
            int responses = 0;
            while (responses < MAX_RESPONSES) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) break;
                boolean received = false;
                for (Probe probe: sockets) {
                    remaining = deadline - System.nanoTime();
                    if (remaining <= 0 || responses >= MAX_RESPONSES) break;
                    int wait = (int) Math.max(1, Math.min(POLL_MS, remaining / 1_000_000L));
                    try {
                        probe.socket().setSoTimeout(wait);
                        byte[] bytes = new byte[MAX_DATAGRAM];
                        DatagramPacket packet = new DatagramPacket(bytes, bytes.length);
                        probe.socket().receive(packet);
                        if (packet.getLength() <= 0 || packet.getLength() > MAX_DATAGRAM
                                || packet.getPort() != Endpoint.MDNS_V4.port() || !onLink(adapter, packet.getAddress())) continue;
                        collector.accept(new Message(Arrays.copyOf(packet.getData(), packet.getLength())), packet.getAddress());
                        responses++;
                        received = true;
                    } catch (SocketTimeoutException ignored) {
                        // ESTA INTERFAZ NO ANUNCIA AHORA; SE PRUEBAN LAS DEMAS HASTA AGOTAR LA VENTANA
                    } catch (IOException | RuntimeException e) {
                        LOGGER.debug(IT, "mDNS ADB receive failed on {}", probe.socket().getLocalAddress(), e);
                    }
                }
                if (!received && sockets.isEmpty()) break;
            }
        } catch (RuntimeException e) {
            LOGGER.debug(IT, "mDNS ADB discovery setup failed for {}", adapter.friendly(), e);
        } finally {
            for (Probe socket: sockets) socket.socket().close();
        }
        return collector.evidence();
    }

    private static void open(List<Probe> sockets, InetAddress source, InetAddress group) {
        try {
            DatagramSocket socket = new DatagramSocket(new InetSocketAddress(source, 0));
            sockets.add(new Probe(socket, group));
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(IT, "mDNS ADB bind failed for {}", source, e);
        }
    }

    private static void send(Probe probe, String service) {
        try {
            Message query = query(service);
            byte[] wire = query.toWire();
            if (wire.length <= MAX_DATAGRAM)
                probe.socket().send(new DatagramPacket(wire, wire.length, new InetSocketAddress(probe.group(), Endpoint.MDNS_V4.port())));
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(IT, "mDNS ADB query failed for {}", service, e);
        }
    }

    static Message query(String service) {
        try {
            Message query = new Message(0);
            query.addRecord(Record.newRecord(Name.fromString(service), Type.PTR, DClass.IN | 0x8000),
                    Section.QUESTION);
            return query;
        } catch (Exception e) {
            throw new IllegalArgumentException("invalid mDNS service", e);
        }
    }

    // SOLO SE ACEPTAN RESPUESTAS DE UNA RED ON-LINK DEL ADAPTADOR: mDNS NUNCA DEBE CRUZAR UN ROUTER
    static boolean onLink(Adapter adapter, InetAddress candidate) {
        Ip ip = Ip.of(candidate);
        if (adapter == null || ip == null || ip.scope() == Ip.Scope.UNSPECIFIED || ip.scope() == Ip.Scope.MULTICAST) return false;
        for (AssignedIp address: ip.v6() ? adapter.unicastV6() : adapter.unicastV4())
            if (address.prefixLength() > 0 && address.network().contains(ip)) return true;
        return false;
    }

    static String sanitize(String value) {
        if (value == null || value.isBlank()) return "";
        StringBuilder clean = new StringBuilder(Math.min(80, value.length()));
        boolean space = false;
        for (int i = 0; i < value.length() && clean.length() < 80; i++) {
            char c = value.charAt(i);
            // DNSJAVA ESCAPA CONTROLES DEL TXT COMO "\\010"; NO DEBEN LLEGAR COMO TEXTO A LA UI/PDF.
            if (c == '\\' && i + 3 < value.length() && value.substring(i + 1, i + 4).chars().allMatch(d -> d >= '0' && d <= '7')) {
                int escaped = (value.charAt(i + 1) - '0') * 64 + (value.charAt(i + 2) - '0') * 8 + value.charAt(i + 3) - '0';
                if (escaped <= 0x1F || escaped == 0x7F) {
                    space = clean.length() > 0;
                    i += 3;
                    continue;
                }
            }
            if (Character.isISOControl(c)) {
                space = clean.length() > 0;
                continue;
            }
            if (Character.isWhitespace(c)) {
                space = clean.length() > 0;
                continue;
            }
            if (space && clean.length() < 80) clean.append(' ');
            space = false;
            clean.append(c);
        }
        return clean.toString().trim();
    }

    private record Probe(DatagramSocket socket, InetAddress group) {}

    static final class Collector {
        private final Map<String, Seen> devices = new LinkedHashMap<>();
        private final Map<String, Set<Ip>> hostAddresses = new LinkedHashMap<>();

        void accept(Message message, InetAddress source) {
            if (message == null) return;
            for (int section = Section.ANSWER; section <= Section.ADDITIONAL; section++)
                for (Record record: message.getSection(section)) {
                    if (record instanceof ARecord a) address(a.getName(), a.getAddress());
                    else if (record instanceof AAAARecord aaaa) address(aaaa.getName(), aaaa.getAddress());
                    else if (record instanceof PTRRecord ptr && service(ptr.getName()) != null) {
                        String service = service(ptr.getName());
                        if (service.equals(serviceOfInstance(ptr.getTarget()))) {
                            Seen seen = device(ptr.getTarget());
                            seen.service(service);
                            seen.ptr = true;
                            seen.fallback(source);
                        }
                    } else if (record instanceof SRVRecord srv && serviceOfInstance(srv.getName()) != null) {
                        Seen seen = device(srv.getName());
                        seen.service(serviceOfInstance(srv.getName()));
                        seen.host = key(srv.getTarget());
                        seen.fallback(source);
                    } else if (record instanceof TXTRecord txt && serviceOfInstance(txt.getName()) != null) {
                        Seen seen = device(txt.getName());
                        seen.service(serviceOfInstance(txt.getName()));
                        metadata(seen, txt);
                        seen.fallback(source);
                    }
                }
        }

        List<Evidence> evidence() {
            List<Seen> values = new ArrayList<>(devices.values());
            for (Seen seen: values)
                if (seen.host != null) seen.addresses.addAll(hostAddresses.getOrDefault(seen.host, Set.of()));
            List<Seen> merged = new ArrayList<>();
            for (Seen seen: values) {
                Seen same = null;
                for (Seen prior: merged)
                    if (prior.host != null && prior.host.equals(seen.host) || prior.addresses.stream().anyMatch(seen.addresses::contains)) {
                        same = prior;
                        break;
                    }
                if (same == null) merged.add(seen);
                else same.merge(seen);
            }
            List<Evidence> out = new ArrayList<>(merged.size());
            for (Seen seen: merged)
                if (seen.ptr && (seen.connect || seen.pairing || seen.legacy)) {
                    Set<Ip> addresses = seen.addresses.isEmpty() ? seen.fallback : seen.addresses;
                    out.add(new Evidence(List.copyOf(addresses), seen.model, seen.name, seen.connect, seen.pairing, seen.legacy));
                }
            out.sort(Comparator.comparing(Evidence::name).thenComparing(Evidence::model)
                    .thenComparing(e -> e.addresses().isEmpty() ? "" : e.addresses().getFirst().text()));
            return List.copyOf(out);
        }

        private void address(Name host, InetAddress address) {
            if (address == null || address.isAnyLocalAddress() || address.isMulticastAddress()) return;
            hostAddresses.computeIfAbsent(key(host), ignored -> new LinkedHashSet<>()).add(Ip.of(address).unzoned());
        }

        private Seen device(Name instance) {
            return devices.computeIfAbsent(key(instance), ignored -> new Seen());
        }
    }

    private static final class Seen {
        final Set<Ip> addresses = new LinkedHashSet<>(), fallback = new LinkedHashSet<>();
        String host, model = "", name = "";
        boolean ptr, connect, pairing, legacy;

        void service(String service) {
            if (TLS_CONNECT.equals(service)) connect = true;
            else if (TLS_PAIRING.equals(service)) pairing = true;
            else if (LEGACY.equals(service)) legacy = true;
        }

        void fallback(InetAddress address) {
            if (address != null && !address.isAnyLocalAddress() && !address.isMulticastAddress())
                fallback.add(Ip.of(address).unzoned());
        }

        void merge(Seen other) {
            addresses.addAll(other.addresses);
            fallback.addAll(other.fallback);
            connect |= other.connect;
            pairing |= other.pairing;
            legacy |= other.legacy;
            ptr |= other.ptr;
            if (model.isEmpty()) model = other.model;
            if (name.isEmpty()) name = other.name;
        }
    }

    private static void metadata(Seen seen, TXTRecord record) {
        for (String text: record.getStrings()) {
            int split = text.indexOf('=');
            if (split <= 0) continue;
            String key = text.substring(0, split).toLowerCase(Locale.ROOT);
            String value = sanitize(text.substring(split + 1));
            if (value.isEmpty()) continue;
            if ((key.equals("product_model") || key.equals("model")) && seen.model.isEmpty()) seen.model = value;
            else if (key.equals("given_name") && seen.name.isEmpty()) seen.name = value;
        }
    }

    private static String service(Name name) {
        String value = key(name);
        return SERVICES.contains(value) ? value : null;
    }

    private static String serviceOfInstance(Name name) {
        String value = key(name);
        for (String service: SERVICES) if (value.endsWith(service) && !value.equals(service)) return service;
        return null;
    }

    private static String key(Name name) {
        return name == null ? "" : name.toString().toLowerCase(Locale.ROOT);
    }
}
