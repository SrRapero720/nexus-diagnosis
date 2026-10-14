package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.PTRRecord;
import org.xbill.DNS.Record;
import org.xbill.DNS.SRVRecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

// DESCUBRE MOVILES POR SUS ANUNCIOS mDNS: ADB (ANDROID CON DEPURACION), QUICK SHARE (ANDROID, CHROMEOS Y WINDOWS) Y
// CONTINUITY DE APPLE (IPHONE, IPAD Y MAC). NO ABRE SESIONES NI CONTACTA LOS PUERTOS ANUNCIADOS; LAS CONSULTAS USAN
// RESPUESTA UNICAST (QU) Y SE ATAN A UNA DIRECCION DEL ADAPTADOR PARA NO MEZCLAR SEGMENTOS. AIRDROP VIAJA POR AWDL
// (WI-FI DIRECTO), ASI QUE SOLO SE VE SI UN EQUIPO LO ANUNCIA EN LA LAN; LA HUELLA DE UN IPHONE EN LA LAN ES CONTINUITY.
public final class MobileDiscovery {
    private static final Marker IT = MarkerManager.getMarker(MobileDiscovery.class.getSimpleName());
    private static final int MAX_RESPONSES = 128, MAX_DATAGRAM = 4096, POLL_MS = 40;
    private static final String TLS_CONNECT = "_adb-tls-connect._tcp.local.";
    private static final String TLS_PAIRING = "_adb-tls-pairing._tcp.local.";
    private static final String LEGACY = "_adb._tcp.local.";
    // NEARBY CONNECTIONS NOMBRA EL SERVICIO CON LOS PRIMEROS 6 BYTES EN HEX DEL SHA-256 DE "NearbySharing"
    private static final String QUICK_SHARE = "_fc9f5ed42c8a._tcp.local.";
    private static final String COMPANION = "_companion-link._tcp.local.";
    private static final String RAPPORT = "_rdlink._tcp.local.";
    private static final String MOBDEV = "_apple-mobdev2._tcp.local.";
    private static final String AIRDROP = "_airdrop._tcp.local.";
    // SOLO macOS PUBLICA SU MODELO EN <host>._device-info._tcp: UN APPLE SIN ESE TXT ES UN IPHONE O IPAD
    private static final String DEVICE_INFO = "_device-info._tcp.local.";
    private static final List<String> SERVICES = List.of(TLS_CONNECT, TLS_PAIRING, LEGACY, QUICK_SHARE, COMPANION, RAPPORT, MOBDEV, AIRDROP);
    private static final Set<String> APPLE = Set.of(COMPANION, RAPPORT, MOBDEV, AIRDROP);

    private MobileDiscovery() {}

    // EVIDENCIA ANUNCIADA POR UN MOVIL; SUS METADATOS PROCEDEN DE LA RED Y NO SON CONFIABLES.
    public record Evidence(List<Ip> addresses, String model, String name, boolean connect, boolean pairing, boolean legacy,
                           boolean quickShare, boolean apple, HostEvidence.Form form) {
        public Evidence {
            // LAS DIRECCIONES ANUNCIADAS SE COMPARAN SIN ZONA; UN GRUPO O 0.0.0.0 NUNCA IDENTIFICA AL EQUIPO
            addresses = addresses == null ? List.of() : addresses.stream().filter(ip -> ip != null
                    && ip.scope() != Ip.Scope.UNSPECIFIED && ip.scope() != Ip.Scope.MULTICAST).map(Ip::unzoned).distinct().toList();
            model = sanitize(model);
            name = sanitize(name);
            form = form == null ? HostEvidence.Form.UNKNOWN : form;
        }

        public boolean adb() {
            return connect || pairing || legacy;
        }

        /** Cualquier anuncio identifica un móvil probable, nunca una sesión autenticada. */
        public boolean mobile() {
            return adb() || quickShare || apple;
        }
    }

    // CONSULTA LOS SERVICIOS PUBLICADOS EN EL ENLACE DEL ADAPTADOR. NO EJECUTA ADB, NO ABRE TCP, NO EMPAREJA Y NO GENERA
    // CREDENCIALES. EL PLAZO CUBRE LA VENTANA COMPLETA DE RECEPCION EN TODOS LOS SOCKETS CREADOS.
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

            for (Probe socket: sockets) for (String service: SERVICES) send(socket, query(service, Type.PTR));
            long deadline = System.nanoTime() + timeoutMs * 1_000_000L, resendAt = deadline - timeoutMs * 500_000L;
            int responses = 0;
            while (responses < MAX_RESPONSES) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) break;
                // UN DATAGRAMA PERDIDO O UN RESPONDEDOR LENTO (ANDROID DEMORA SUS RESPUESTAS QU) TIENE UNA SEGUNDA OPORTUNIDAD
                if (resendAt != 0 && System.nanoTime() >= resendAt) {
                    resendAt = 0;
                    for (Probe socket: sockets) for (String service: SERVICES) send(socket, query(service, Type.PTR));
                }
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
                        // EL MODELO DE UN MAC SE PIDE AL VUELO AL CONOCER SU HOST; LA RESPUESTA CAE EN ESTA MISMA VENTANA
                        collector.accept(new Message(Arrays.copyOf(packet.getData(), packet.getLength())), packet.getAddress(),
                                followUp -> send(probe, followUp));
                        responses++;
                    } catch (SocketTimeoutException ignored) {
                        // ESTA INTERFAZ NO ANUNCIA AHORA; SE PRUEBAN LAS DEMAS HASTA AGOTAR LA VENTANA
                    } catch (IOException | RuntimeException e) {
                        LOGGER.debug(IT, "mDNS mobile receive failed on {}", probe.socket().getLocalAddress(), e);
                    }
                }
            }
        } catch (RuntimeException e) {
            LOGGER.debug(IT, "mDNS mobile discovery setup failed for {}", adapter.friendly(), e);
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
            LOGGER.debug(IT, "mDNS mobile bind failed for {}", source, e);
        }
    }

    private static void send(Probe probe, Message query) {
        try {
            byte[] wire = query.toWire();
            if (wire.length <= MAX_DATAGRAM)
                probe.socket().send(new DatagramPacket(wire, wire.length, new InetSocketAddress(probe.group(), Endpoint.MDNS_V4.port())));
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(IT, "mDNS mobile query failed for {}", query.getQuestion(), e);
        }
    }

    static Message query(String name, int type) {
        try {
            Message query = new Message(0);
            query.addRecord(Record.newRecord(Name.fromString(name), type, DClass.IN | 0x8000), Section.QUESTION);
            return query;
        } catch (Exception e) {
            throw new IllegalArgumentException("invalid mDNS name", e);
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

    // TEXTO ANUNCIADO POR LA RED: SIN CONTROLES, ESPACIOS COLAPSADOS Y A LO SUMO 80 CARACTERES
    static String sanitize(String value) {
        if (value == null || value.isBlank()) return "";
        StringBuilder clean = new StringBuilder(Math.min(80, value.length()));
        boolean space = false;
        for (int i = 0; i < value.length() && clean.length() < 80; i++) {
            char c = value.charAt(i);
            if (Character.isISOControl(c) || Character.isWhitespace(c) || Character.getType(c) == Character.FORMAT) {
                space = clean.length() > 0;
                continue;
            }
            if (space) clean.append(' ');
            space = false;
            clean.append(c);
        }
        return clean.toString().trim();
    }

    // DECODIFICA LA INFORMACION DE EXTREMO DE QUICK SHARE (TXT n=base64url): BYTE 0 = VERSION(3) VISIBILIDAD(1)
    // TIPO(3) RESERVADO(1), 16 BYTES ALEATORIOS, LONGITUD DEL NOMBRE Y EL NOMBRE EN UTF-8
    static Object[] quickShareInfo(byte[] encoded) {
        byte[] info;
        try {
            String text = new String(encoded, StandardCharsets.US_ASCII).trim();
            String padded = text + "=".repeat((4 - text.length() % 4) % 4);
            info = text.indexOf('-') >= 0 || text.indexOf('_') >= 0 ? Base64.getUrlDecoder().decode(padded) : Base64.getDecoder().decode(padded);
        } catch (IllegalArgumentException malformed) {
            return null;
        }
        if (info.length < 1) return null;
        HostEvidence.Form form = switch ((info[0] >> 1) & 7) {
            case 1 -> HostEvidence.Form.PHONE;
            case 2 -> HostEvidence.Form.TABLET;
            case 3 -> HostEvidence.Form.LAPTOP;
            default -> HostEvidence.Form.UNKNOWN;
        };
        String name = "";
        if (info.length >= 18) {
            int length = info[17] & 0xFF;
            if (length > 0 && 18 + length <= info.length) name = new String(info, 18, length, StandardCharsets.UTF_8);
        }
        return new Object[]{form, name};
    }

    private record Probe(DatagramSocket socket, InetAddress group) {}

    static final class Collector {
        private final Map<String, Seen> devices = new LinkedHashMap<>();
        private final Map<String, Set<Ip>> hostAddresses = new LinkedHashMap<>();
        private final Map<String, String> hostModels = new LinkedHashMap<>();
        private final Set<String> asked = new LinkedHashSet<>();

        void accept(Message message, InetAddress source, Consumer<Message> followUp) {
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
                            // CONTINUITY NOMBRA LA INSTANCIA CON EL NOMBRE VISIBLE DEL EQUIPO ("iPhone de Ana")
                            if (APPLE.contains(service) && seen.name.isEmpty()) seen.name = sanitize(label(ptr.getTarget()));
                        }
                    } else if (record instanceof SRVRecord srv && serviceOfInstance(srv.getName()) != null) {
                        String service = serviceOfInstance(srv.getName());
                        Seen seen = device(srv.getName());
                        seen.service(service);
                        seen.host = key(srv.getTarget());
                        seen.fallback(source);
                        if (APPLE.contains(service) && asked.add(seen.host) && followUp != null && srv.getTarget().labels() > 1) {
                            try { followUp.accept(query(label(srv.getTarget()) + "." + DEVICE_INFO, Type.TXT)); }
                            catch (RuntimeException unusable) { /* UN HOST CON ETIQUETA ILEGAL NO DETIENE EL RESTO DEL PAQUETE. */ }
                        }
                    } else if (record instanceof TXTRecord txt && key(txt.getName()).endsWith("." + DEVICE_INFO)) {
                        for (byte[] text: txt.getStringsAsByteArrays()) {
                            String field = new String(text, StandardCharsets.UTF_8);
                            if (field.regionMatches(true, 0, "model=", 0, 6))
                                hostModels.putIfAbsent(key(txt.getName()).substring(0, key(txt.getName()).length() - DEVICE_INFO.length()) + "local.", sanitize(field.substring(6)));
                        }
                    } else if (record instanceof TXTRecord txt && serviceOfInstance(txt.getName()) != null) {
                        String service = serviceOfInstance(txt.getName());
                        Seen seen = device(txt.getName());
                        seen.service(service);
                        metadata(seen, service, txt);
                        seen.fallback(source);
                    }
                }
        }

        List<Evidence> evidence() {
            List<Seen> values = new ArrayList<>(devices.values());
            for (Seen seen: values) {
                if (seen.host == null) continue;
                seen.addresses.addAll(hostAddresses.getOrDefault(seen.host, Set.of()));
                if (seen.model.isEmpty()) seen.model = hostModels.getOrDefault(seen.host, "");
            }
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
                if (seen.ptr && (seen.connect || seen.pairing || seen.legacy || seen.quickShare || seen.apple)) {
                    Set<Ip> addresses = seen.addresses.isEmpty() ? seen.fallback : seen.addresses;
                    // UN MAC DECLARA SU MODELO; SIN PISTA DE FORMATO EN EL, QUEDA COMO PORTATIL Y NUNCA COMO IPHONE
                    HostEvidence.Form form = seen.form != HostEvidence.Form.UNKNOWN ? seen.form
                            : seen.apple && !seen.model.isEmpty() ? HostEvidence.Form.LAPTOP : HostEvidence.Form.UNKNOWN;
                    out.add(new Evidence(List.copyOf(addresses), seen.model, seen.name, seen.connect, seen.pairing, seen.legacy,
                            seen.quickShare, seen.apple, form));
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
        boolean ptr, connect, pairing, legacy, quickShare, apple;
        HostEvidence.Form form = HostEvidence.Form.UNKNOWN;

        void service(String service) {
            if (TLS_CONNECT.equals(service)) connect = true;
            else if (TLS_PAIRING.equals(service)) pairing = true;
            else if (LEGACY.equals(service)) legacy = true;
            else if (QUICK_SHARE.equals(service)) quickShare = true;
            else if (APPLE.contains(service)) apple = true;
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
            quickShare |= other.quickShare;
            apple |= other.apple;
            ptr |= other.ptr;
            if (form == HostEvidence.Form.UNKNOWN) form = other.form;
            if (model.isEmpty()) model = other.model;
            if (name.isEmpty()) name = other.name;
        }
    }

    // ADB PUBLICA product_model/model Y given_name; QUICK SHARE EMPAQUETA FORMATO Y NOMBRE EN n
    private static void metadata(Seen seen, String service, TXTRecord record) {
        for (byte[] bytes: record.getStringsAsByteArrays()) {
            String text = new String(bytes, StandardCharsets.UTF_8);
            int split = text.indexOf('=');
            if (split <= 0) continue;
            String key = text.substring(0, split).toLowerCase(Locale.ROOT);
            if (QUICK_SHARE.equals(service)) {
                if (!key.equals("n")) continue;
                Object[] info = quickShareInfo(Arrays.copyOfRange(bytes, split + 1, bytes.length));
                if (info == null) continue;
                if (seen.form == HostEvidence.Form.UNKNOWN) seen.form = (HostEvidence.Form) info[0];
                if (seen.name.isEmpty()) seen.name = sanitize((String) info[1]);
                continue;
            }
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

    // PRIMERA ETIQUETA DEL NOMBRE DECODIFICADA EN UTF-8 (dnsjava ESCAPA ESPACIOS Y ACENTOS EN toString)
    private static String label(Name name) {
        if (name == null || name.labels() == 0) return "";
        byte[] raw = name.getLabel(0);
        return raw.length <= 1 ? "" : new String(raw, 1, raw.length - 1, StandardCharsets.UTF_8);
    }
}
