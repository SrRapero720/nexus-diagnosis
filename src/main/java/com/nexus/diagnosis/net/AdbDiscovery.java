package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpUnicast;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.PTRRecord;
import org.xbill.DNS.Record;
import org.xbill.DNS.SRVRecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Descubre anuncios ADB por mDNS sin abrir una sesion ADB ni contactar los puertos anunciados. Las consultas usan
 * respuesta unicast (QU) y se atan a una direccion concreta del adaptador para no mezclar segmentos locales.
 */
public final class AdbDiscovery {
    private static final Marker IT = MarkerManager.getMarker(AdbDiscovery.class.getSimpleName());
    private static final int MDNS_PORT = 5353, MAX_RESPONSES = 64, MAX_DATAGRAM = 4096, POLL_MS = 40;
    private static final String TLS_CONNECT = "_adb-tls-connect._tcp.local.";
    private static final String TLS_PAIRING = "_adb-tls-pairing._tcp.local.";
    private static final String LEGACY = "_adb._tcp.local.";
    private static final List<String> SERVICES = List.of(TLS_CONNECT, TLS_PAIRING, LEGACY);

    private AdbDiscovery() {}

    /** Evidencia anunciada por un dispositivo ADB; sus metadatos proceden de la red y no son confiables. */
    public record Evidence(List<String> addresses, String model, String name, boolean connect, boolean pairing,
                           boolean legacy) {
        public Evidence {
            LinkedHashSet<String> clean = new LinkedHashSet<>();
            if (addresses != null) for (String address: addresses) {
                InetAddress parsed = IpTools.parseIp(address);
                if (parsed != null && !parsed.isAnyLocalAddress() && !parsed.isMulticastAddress())
                    clean.add(IpTools.stripZone(parsed.getHostAddress()));
            }
            addresses = List.copyOf(clean);
            model = sanitize(model);
            name = sanitize(name);
        }

        /** Cualquier servicio ADB anunciado identifica un Android probable, nunca una sesion autenticada. */
        public boolean android() {
            return connect || pairing || legacy;
        }
    }

    /**
     * Consulta los servicios ADB publicados en el enlace del adaptador. No ejecuta adb, no abre TCP, no empareja y
     * no genera credenciales. El plazo cubre la ventana completa de recepcion en todos los sockets creados.
     */
    public static List<Evidence> discover(IphlpAdapter adapter, int timeoutMs) {
        if (timeoutMs < 100 || timeoutMs > 2000) throw new IllegalArgumentException("timeout must be 100..2000 ms");
        if (adapter == null) throw new IllegalArgumentException("adapter is required");

        Collector collector = new Collector();
        List<Probe> sockets = new ArrayList<>(2);
        try {
            InetAddress v4 = sourceV4(adapter.unicastV4());
            if (v4 != null) open(sockets, v4, v4Group());
            InetAddress v6 = sourceV6(adapter);
            if (v6 != null) open(sockets, v6, v6Group(adapter));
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
                                || packet.getPort() != MDNS_PORT || !onLink(adapter, packet.getAddress())) continue;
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
                probe.socket().send(new DatagramPacket(wire, wire.length, new InetSocketAddress(probe.group(), MDNS_PORT)));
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

    static boolean onLink(IphlpAdapter adapter, InetAddress candidate) {
        if (adapter == null || candidate == null || candidate.isAnyLocalAddress() || candidate.isMulticastAddress())
            return false;
        List<IphlpUnicast> addresses = candidate.getAddress().length == 4 ? adapter.unicastV4() : adapter.unicastV6();
        if (addresses == null) return false;
        for (IphlpUnicast address: addresses) {
            InetAddress local = IpTools.parseIp(address.ip());
            if (local == null || local.getAddress().length != candidate.getAddress().length) continue;
            int bits = candidate.getAddress().length * Byte.SIZE;
            if (address.prefix() <= 0 || address.prefix() > bits) continue;
            if (samePrefix(local.getAddress(), candidate.getAddress(), address.prefix())) return true;
        }
        return false;
    }

    private static boolean samePrefix(byte[] first, byte[] second, int prefix) {
        int whole = prefix / Byte.SIZE, remaining = prefix % Byte.SIZE;
        for (int i = 0; i < whole; i++) if (first[i] != second[i]) return false;
        if (remaining == 0) return true;
        int mask = 0xFF << (Byte.SIZE - remaining);
        return (first[whole] & mask) == (second[whole] & mask);
    }

    private static InetAddress sourceV4(List<IphlpUnicast> addresses) {
        if (addresses == null) return null;
        for (IphlpUnicast address: addresses) {
            InetAddress parsed = IpTools.parseIp(address.ip());
            if (parsed != null && parsed.getAddress().length == 4 && !parsed.isAnyLocalAddress()) return parsed;
        }
        return null;
    }

    private static InetAddress sourceV6(IphlpAdapter adapter) {
        if (adapter.unicastV6() == null) return null;
        int scope = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : adapter.ifIndex();
        if (scope <= 0) return null;
        for (IphlpUnicast address: adapter.unicastV6()) {
            InetAddress parsed = IpTools.parseIp(address.ip());
            if (!(parsed instanceof Inet6Address) || parsed.isAnyLocalAddress() || parsed.isMulticastAddress()) continue;
            try {
                return Inet6Address.getByAddress(null, parsed.getAddress(), scope);
            } catch (UnknownHostException ignored) {
                // LOS 16 BYTES DE Inet6Address SIEMPRE SON VALIDOS; CONTINUA SOLO POR DEFENSA
            }
        }
        return null;
    }

    private static InetAddress v4Group() {
        try {
            return InetAddress.getByName("224.0.0.251");
        } catch (UnknownHostException e) {
            throw new IllegalStateException("IPv4 mDNS group unavailable", e);
        }
    }

    private static InetAddress v6Group(IphlpAdapter adapter) {
        int scope = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : adapter.ifIndex();
        byte[] group = new byte[16];
        group[0] = (byte) 0xFF;
        group[1] = 0x02;
        group[15] = (byte) 0xFB;
        try {
            return Inet6Address.getByAddress(null, group, scope);
        } catch (UnknownHostException e) {
            throw new IllegalStateException("IPv6 mDNS group unavailable", e);
        }
    }

    static String sanitize(String value) {
        if (value == null || value.isBlank()) return "";
        StringBuilder clean = new StringBuilder(Math.min(80, value.length()));
        boolean space = false;
        for (int i = 0; i < value.length() && clean.length() < 80; i++) {
            char c = value.charAt(i);
            // DNSJAVA ESCAPA CONTROLES DEL TXT COMO "\\010"; NO DEBEN LLEGAR COMO TEXTO A LA UI/PDF.
            if (c == '\\' && i + 3 < value.length() && octal(value, i + 1)) {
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

    private static boolean octal(String value, int at) {
        return value.charAt(at) >= '0' && value.charAt(at) <= '7'
                && value.charAt(at + 1) >= '0' && value.charAt(at + 1) <= '7'
                && value.charAt(at + 2) >= '0' && value.charAt(at + 2) <= '7';
    }

    private record Probe(DatagramSocket socket, InetAddress group) {}

    static final class Collector {
        private final Map<String, Seen> devices = new LinkedHashMap<>();
        private final Map<String, Set<String>> hostAddresses = new LinkedHashMap<>();

        void accept(Message message, InetAddress source) {
            if (message == null) return;
            for (int section = Section.ANSWER; section <= Section.ADDITIONAL; section++) for (Record record: message.getSection(section)) {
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
            for (Seen seen: values) if (seen.host != null) seen.addresses.addAll(hostAddresses.getOrDefault(seen.host, Set.of()));
            List<Seen> merged = new ArrayList<>();
            for (Seen seen: values) {
                Seen same = null;
                for (Seen prior: merged) if (sameDevice(prior, seen)) {
                    same = prior;
                    break;
                }
                if (same == null) merged.add(seen);
                else same.merge(seen);
            }
            List<Evidence> out = new ArrayList<>(merged.size());
            for (Seen seen: merged) if (seen.ptr && (seen.connect || seen.pairing || seen.legacy)) {
                Set<String> addresses = seen.addresses.isEmpty() ? seen.fallback : seen.addresses;
                out.add(new Evidence(List.copyOf(addresses), seen.model, seen.name, seen.connect, seen.pairing, seen.legacy));
            }
            out.sort(Comparator.comparing(Evidence::name).thenComparing(Evidence::model)
                    .thenComparing(e -> e.addresses().isEmpty() ? "" : e.addresses().getFirst()));
            return List.copyOf(out);
        }

        private void address(Name host, InetAddress address) {
            if (address == null || address.isAnyLocalAddress() || address.isMulticastAddress()) return;
            hostAddresses.computeIfAbsent(key(host), ignored -> new LinkedHashSet<>()).add(address.getHostAddress());
        }

        private Seen device(Name instance) {
            return devices.computeIfAbsent(key(instance), ignored -> new Seen());
        }
    }

    private static final class Seen {
        final Set<String> addresses = new LinkedHashSet<>(), fallback = new LinkedHashSet<>();
        String host, model = "", name = "";
        boolean ptr, connect, pairing, legacy;

        void service(String service) {
            if (TLS_CONNECT.equals(service)) connect = true;
            else if (TLS_PAIRING.equals(service)) pairing = true;
            else if (LEGACY.equals(service)) legacy = true;
        }

        void fallback(InetAddress address) {
            if (address != null && !address.isAnyLocalAddress() && !address.isMulticastAddress()) fallback.add(address.getHostAddress());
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

    private static boolean sameDevice(Seen first, Seen second) {
        if (first.host != null && first.host.equals(second.host)) return true;
        for (String address: first.addresses) if (second.addresses.contains(address)) return true;
        return false;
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
