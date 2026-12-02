package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.BoundedCache;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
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
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Descubre los anuncios del enlace: móviles por mDNS (ADB, Quick Share y Continuity de Apple), los demás servicios mDNS (Cast, AirPlay, impresión, escaneo, SMB) y los equipos UPnP por SSDP.
 * No abre sesiones ni contacta los puertos anunciados salvo la descripción UPnP.
 * Las consultas usan respuesta unicast (QU) y se atan a una dirección del adaptador para no mezclar segmentos.
 * AirDrop viaja por AWDL, así que la huella de un iPhone en la LAN es Continuity.
 */
public final class MobileDiscovery {
    private static final Marker IT = MarkerManager.getMarker(MobileDiscovery.class.getSimpleName());
    // RFC 6762: UNA RESPUESTA mDNS PUEDE LLEGAR A 9000 BYTES
    private static final int MAX_RESPONSES = 256, MAX_DATAGRAM = 9_000, POLL_MS = 40;
    private static final String TLS_CONNECT = "_adb-tls-connect._tcp.local.";
    private static final String TLS_PAIRING = "_adb-tls-pairing._tcp.local.";
    private static final String LEGACY = "_adb._tcp.local.";
    // NEARBY CONNECTIONS NOMBRA EL SERVICIO CON LOS PRIMEROS 6 BYTES EN HEX DEL SHA-256 DE "NearbySharing"
    private static final String QUICK_SHARE = "_fc9f5ed42c8a._tcp.local.";
    private static final String COMPANION = "_companion-link._tcp.local.";
    private static final String RAPPORT = "_rdlink._tcp.local.";
    private static final String MOBDEV = "_apple-mobdev2._tcp.local.";
    private static final String AIRDROP = "_airdrop._tcp.local.";
    // macOS PUBLICA SU MODELO EN <host>._device-info._tcp. UN NAS SAMBA SUELE DECLARAR Xserve O RackMac
    private static final String DEVICE_INFO = "_device-info._tcp.local.";
    private static final String CAST = "_googlecast._tcp.local.", AIRPLAY = "_airplay._tcp.local.", RAOP = "_raop._tcp.local.";
    private static final String HOMEKIT = "_hap._tcp.local.", SMB = "_smb._tcp.local.";
    private static final List<String> MOBILE = List.of(TLS_CONNECT, TLS_PAIRING, LEGACY, QUICK_SHARE, COMPANION, RAPPORT, MOBDEV, AIRDROP);
    private static final Set<String> APPLE = Set.of(COMPANION, RAPPORT, MOBDEV, AIRDROP);
    // SERVICIOS DE EQUIPO Y SU SEÑAL. VIAJAN JUNTOS EN UN MENSAJE DE VARIAS PREGUNTAS (LOS DE MOVIL VAN UNO POR MENSAJE)
    private static final Map<String, HostEvidence.Signal> ANNOUNCED = Map.ofEntries(Map.entry(CAST, HostEvidence.Signal.CAST),
            Map.entry(AIRPLAY, HostEvidence.Signal.AIRPLAY), Map.entry(RAOP, HostEvidence.Signal.RAOP),
            Map.entry("_androidtvremote2._tcp.local.", HostEvidence.Signal.ANDROID_TV),
            Map.entry("_spotify-connect._tcp.local.", HostEvidence.Signal.SPOTIFY), Map.entry("_sonos._tcp.local.", HostEvidence.Signal.SONOS),
            Map.entry("_amzn-wplay._tcp.local.", HostEvidence.Signal.AMAZON), Map.entry(HOMEKIT, HostEvidence.Signal.HOMEKIT),
            Map.entry("_nvstream._tcp.local.", HostEvidence.Signal.GAMESTREAM), Map.entry("_ipp._tcp.local.", HostEvidence.Signal.IPP),
            Map.entry("_ipps._tcp.local.", HostEvidence.Signal.IPP), Map.entry("_printer._tcp.local.", HostEvidence.Signal.LPD),
            Map.entry("_pdl-datastream._tcp.local.", HostEvidence.Signal.RAW), Map.entry("_uscan._tcp.local.", HostEvidence.Signal.ESCL),
            Map.entry("_uscans._tcp.local.", HostEvidence.Signal.ESCL), Map.entry("_scanner._tcp.local.", HostEvidence.Signal.SCANNER),
            Map.entry(SMB, HostEvidence.Signal.SMB), Map.entry("_workstation._tcp.local.", HostEvidence.Signal.WORKSTATION),
            Map.entry("_ssh._tcp.local.", HostEvidence.Signal.SSH), Map.entry("_http._tcp.local.", HostEvidence.Signal.HTTP));
    // EL NOMBRE DE INSTANCIA DE ESTOS SERVICIOS NO NOMBRA AL EQUIPO ("host [mac]", "usuario@host", UN IDENTIFICADOR O UN
    // PORTAL CUALQUIERA). CAST LLEVA EL NOMBRE VISIBLE EN SU TXT fn
    private static final Set<HostEvidence.Signal> UNNAMED = EnumSet.of(HostEvidence.Signal.WORKSTATION, HostEvidence.Signal.SSH,
            HostEvidence.Signal.HTTP, HostEvidence.Signal.CAST, HostEvidence.Signal.SPOTIFY);
    // IMPRESION Y ESCANEO PUBLICAN SU MODELO EN ty
    private static final Set<HostEvidence.Signal> PRINT_SCAN = EnumSet.of(HostEvidence.Signal.IPP, HostEvidence.Signal.LPD,
            HostEvidence.Signal.RAW, HostEvidence.Signal.ESCL, HostEvidence.Signal.SCANNER);
    // SERVICIOS CONOCIDOS Y SU SUFIJO ".servicio" CALCULADO UNA VEZ PARA RECONOCER NOMBRES DE INSTANCIA
    private static final List<String> SERVICES, SUFFIXES;
    static {
        List<String> all = new ArrayList<>(MOBILE);
        all.addAll(ANNOUNCED.keySet());
        SERVICES = List.copyOf(all);
        SUFFIXES = SERVICES.stream().map(service -> "." + service).toList();
    }
    // SSDP: UN M-SEARCH upnp:rootdevice POR ORIGEN Y MINUTO. LA DESCRIPCION DE CADA EQUIPO SE RELEE CADA 10 MINUTOS
    private static final Duration UPNP_FRESHNESS = Duration.ofSeconds(60);
    private static final long DESCRIPTION_TTL_NS = TimeUnit.MINUTES.toNanos(10);
    private static final int MAX_DESCRIPTIONS = 16;
    private static final BoundedCache<String, Described> DESCRIPTIONS = new BoundedCache<>(256);
    // LOS SERVICIOS DE EQUIPO CAMBIAN POCO: SU BUSQUEDA DE VARIAS PREGUNTAS SE COMPARTE UN MINUTO POR INTERFAZ, Y EL MODELO
    // DE _device-info SE PIDE COMO MUCHO UNA VEZ CADA 10 MINUTOS POR HOST
    private static final Duration SERVICES_FRESHNESS = Duration.ofSeconds(60);
    private static final long MODEL_TTL_NS = TimeUnit.MINUTES.toNanos(10);
    private static final BoundedCache<String, Model> MODELS = new BoundedCache<>(256);

    private MobileDiscovery() {}

    /**
     * Anuncio observado en el enlace. Sus metadatos proceden de la red y no son confiables.
     *
     * @param addresses direcciones del equipo que anunció
     * @param model modelo anunciado (ADB, Quick Share, {@code _device-info}, Cast, AirPlay o UPnP)
     * @param name nombre visible anunciado
     * @param connect anunció {@code _adb-tls-connect}
     * @param pairing anunció {@code _adb-tls-pairing}
     * @param legacy anunció el ADB heredado
     * @param quickShare anunció Quick Share
     * @param apple anunció Continuity
     * @param form formato declarado por Quick Share o deducido del modelo Apple
     * @param signals otros servicios anunciados por mDNS o SSDP
     */
    public record Evidence(List<Ip> addresses, String model, String name, boolean connect, boolean pairing, boolean legacy,
                           boolean quickShare, boolean apple, HostEvidence.Form form, Set<HostEvidence.Signal> signals) {
        /** Valida y normaliza la evidencia: descarta direcciones de grupo o 0.0.0.0, quita la zona y sanea los textos. */
        public Evidence {
            // LAS DIRECCIONES ANUNCIADAS SE COMPARAN SIN ZONA. UN GRUPO O 0.0.0.0 NUNCA IDENTIFICA AL EQUIPO
            addresses = addresses == null ? List.of() : addresses.stream().filter(ip -> ip != null
                    && ip.scope() != Ip.Scope.UNSPECIFIED && ip.scope() != Ip.Scope.MULTICAST).map(Ip::unzoned).distinct().toList();
            model = sanitize(model);
            name = sanitize(name);
            form = form == null ? HostEvidence.Form.UNKNOWN : form;
            signals = signals == null || signals.isEmpty() ? Set.of() : Collections.unmodifiableSet(EnumSet.copyOf(signals));
        }

        /** Verdadero si anunció cualquier servicio ADB. */
        public boolean adb() {
            return connect || pairing || legacy;
        }

        /** Cualquier anuncio de móvil identifica un móvil probable, nunca una sesión autenticada. */
        public boolean mobile() {
            return adb() || quickShare || apple;
        }

        /** Verdadero si aporta evidencia: un anuncio de móvil o cualquier otro servicio. */
        public boolean announced() {
            return mobile() || !signals.isEmpty();
        }
    }

    /**
     * Consulta los servicios publicados en el enlace del adaptador sin ejecutar ADB, abrir TCP, emparejar ni generar credenciales.
     * Los móviles se preguntan en cada ronda y los servicios de equipo y SSDP corren en paralelo y se comparten un minuto.
     * Solo una búsqueda o una descripción UPnP nueva puede alargar la ronda, como mucho otro plazo.
     */
    public static List<Evidence> discover(Adapter adapter, int timeoutMs) {
        if (timeoutMs < 100 || timeoutMs > 2000) throw new IllegalArgumentException("timeout must be 100..2000 ms");
        if (adapter == null) throw new IllegalArgumentException("adapter is required");

        List<Future<List<Evidence>>> shared = new ArrayList<>(2);
        List<Evidence> out = new ArrayList<>();
        try {
            shared.add(Threads.fanout().submit(() -> services(adapter, timeoutMs)));
            AssignedIp origin = adapter.source(Endpoint.MDNS_V4.ip());
            if (origin != null) {
                Ip source = origin.ip();
                shared.add(Threads.fanout().submit(() -> upnp(adapter, source, timeoutMs)));
            }
            out.addAll(listen(adapter, timeoutMs, false));
            for (Future<List<Evidence>> future: shared)
                try {
                    out.addAll(future.get(timeoutMs + 500L, TimeUnit.MILLISECONDS));
                } catch (ExecutionException | TimeoutException late) {
                    LOGGER.debug(IT, "Shared link discovery unavailable for {}", adapter.friendly(), late);
                }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (RuntimeException e) {
            LOGGER.debug(IT, "Link discovery failed for {}", adapter.friendly(), e);
        } finally {
            for (Future<List<Evidence>> future: shared) future.cancel(true);
        }
        return List.copyOf(out);
    }

    // UNA VENTANA DE ESCUCHA EN LOS SOCKETS IPV4 E IPV6 DEL ADAPTADOR: CONSULTA (MOVILES O SERVICIOS DE EQUIPO), REENVIO A
    // MITAD DEL PLAZO Y CADA RESPUESTA ON-LINK AL COLECTOR. UNA INTERRUPCION CORTA LA VENTANA
    private static List<Evidence> listen(Adapter adapter, int timeoutMs, boolean device) {
        Collector collector = new Collector(MODELS);
        List<Probe> sockets = new ArrayList<>(2);
        try {
            AssignedIp origin = adapter.source(Endpoint.MDNS_V4.ip());
            if (origin != null) open(sockets, origin.ip().inet(), Endpoint.MDNS_V4.ip().inet());
            // IPV6 mDNS VIAJA AL GRUPO ff02::fb DEL ENLACE: ORIGEN Y GRUPO LLEVAN LA ZONA DE LA INTERFAZ
            int scope = adapter.ipv6IfIndex() > 0 ? adapter.ipv6IfIndex() : adapter.ifIndex();
            InetAddress v6 = scope <= 0 ? null : adapter.unicastV6().stream().map(AssignedIp::ip)
                    .filter(ip -> ip.scope() != Ip.Scope.UNSPECIFIED && ip.scope() != Ip.Scope.MULTICAST)
                    .findFirst().map(ip -> ip.zoned(scope).inet()).orElse(null);
            if (v6 != null) open(sockets, v6, Endpoint.MDNS_V6.ip().zoned(scope).inet());
            if (sockets.isEmpty()) return List.of();

            for (Probe socket: sockets) browse(socket, device);
            long deadline = System.nanoTime() + timeoutMs * 1_000_000L, resendAt = deadline - timeoutMs * 500_000L;
            // UN SOLO BUFER POR VENTANA: CADA RESPUESTA SE COPIA A SU TAMAÑO ANTES DE LEERLA
            byte[] bytes = new byte[MAX_DATAGRAM];
            DatagramPacket packet = new DatagramPacket(bytes, bytes.length);
            int responses = 0;
            while (responses < MAX_RESPONSES && !Thread.currentThread().isInterrupted()) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) break;
                // UN DATAGRAMA PERDIDO O UN RESPONDEDOR LENTO (ANDROID DEMORA SUS RESPUESTAS QU) TIENE UNA SEGUNDA OPORTUNIDAD
                if (resendAt != 0 && System.nanoTime() >= resendAt) {
                    resendAt = 0;
                    for (Probe socket: sockets) browse(socket, device);
                }
                for (Probe probe: sockets) {
                    remaining = deadline - System.nanoTime();
                    if (remaining <= 0 || responses >= MAX_RESPONSES) break;
                    int wait = (int) Math.max(1, Math.min(POLL_MS, remaining / 1_000_000L));
                    try {
                        probe.socket().setSoTimeout(wait);
                        packet.setLength(bytes.length);
                        probe.socket().receive(packet);
                        if (packet.getLength() <= 0 || packet.getLength() > MAX_DATAGRAM
                                || packet.getPort() != Endpoint.MDNS_V4.port() || !onLink(adapter, packet.getAddress())) continue;
                        // EL MODELO DE UN EQUIPO APPLE SE PIDE AL VUELO AL CONOCER SU HOST. LA RESPUESTA CAE EN ESTA VENTANA
                        collector.accept(new Message(Arrays.copyOf(bytes, packet.getLength())), packet.getAddress(),
                                followUp -> send(probe, followUp));
                        responses++;
                    } catch (SocketTimeoutException ignored) {
                        // ESTA INTERFAZ NO ANUNCIA AHORA. SE PRUEBAN LAS DEMAS HASTA AGOTAR LA VENTANA
                    } catch (IOException | RuntimeException e) {
                        LOGGER.debug(IT, "mDNS receive failed on {}", probe.socket().getLocalAddress(), e);
                    }
                }
            }
            return collector.evidence();
        } finally {
            for (Probe socket: sockets) socket.socket().close();
        }
    }

    // SERVICIOS DE EQUIPO DEL ENLACE COMPARTIDOS ENTRE RONDAS UN MINUTO POR INTERFAZ. UNA BUSQUEDA INTERRUMPIDA NO DEJA CACHE
    private static List<Evidence> services(Adapter adapter, int timeoutMs) {
        try {
            return Diagnostics.measure(new ServicesKey(adapter.ifIndex()), SERVICES_FRESHNESS, () -> {
                List<Evidence> found = listen(adapter, timeoutMs, true);
                if (Thread.currentThread().isInterrupted()) throw new CancellationException("mDNS service browse interrupted");
                return found;
            });
        } catch (CancellationException cancelled) {
            throw cancelled;
        } catch (RuntimeException busy) {
            LOGGER.debug(IT, "mDNS service browse skipped on {}", adapter.friendly(), busy);
            return List.of();
        }
    }

    private static void open(List<Probe> sockets, InetAddress source, InetAddress group) {
        try {
            DatagramSocket socket = new DatagramSocket(new InetSocketAddress(source, 0));
            sockets.add(new Probe(socket, group));
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(IT, "mDNS bind failed for {}", source, e);
        }
    }

    // CADA SERVICIO DE MOVIL VA EN SU PROPIO MENSAJE. LOS DE EQUIPO EN UN UNICO MENSAJE DE VARIAS PREGUNTAS
    private static void browse(Probe socket, boolean device) {
        if (!device) {
            for (String service: MOBILE) send(socket, query(service, Type.PTR));
            return;
        }
        Message batch = new Message(0);
        for (String service: ANNOUNCED.keySet()) batch.addRecord(query(service, Type.PTR).getQuestion(), Section.QUESTION);
        send(socket, batch);
    }

    private static void send(Probe probe, Message query) {
        try {
            byte[] wire = query.toWire();
            if (wire.length <= MAX_DATAGRAM)
                probe.socket().send(new DatagramPacket(wire, wire.length, new InetSocketAddress(probe.group(), Endpoint.MDNS_V4.port())));
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(IT, "mDNS query failed for {}", query.getQuestion(), e);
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

    // TEXTO ANUNCIADO POR LA RED: SIN CONTROLES NI FORMATO, ESPACIOS COLAPSADOS Y A LO SUMO 80 CARACTERES
    static String sanitize(String value) {
        return Text.clean(value, 80);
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

    // EQUIPOS UPnP DEL ENLACE: LA BUSQUEDA SE COMPARTE ENTRE RONDAS DURANTE UN MINUTO. UNA RONDA CANCELADA NO DEJA CACHE
    private static List<Evidence> upnp(Adapter adapter, Ip source, int timeoutMs) {
        try {
            return Diagnostics.measure(new UpnpKey(source), UPNP_FRESHNESS, () -> {
                List<Ssdp.Reply> replies;
                try {
                    replies = Ssdp.search(source, "upnp:rootdevice", timeoutMs);
                } catch (IOException | IllegalArgumentException failure) {
                    if (Thread.currentThread().isInterrupted()) throw new CancellationException("SSDP search interrupted");
                    LOGGER.debug(IT, "SSDP search failed from {}", source, failure);
                    return List.of();
                }
                // UNA RAIZ POR EQUIPO DEL ENLACE. LAS DESCRIPCIONES QUE FALTAN SE LEEN EN PARALELO DENTRO DEL MISMO PLAZO
                Map<Ip, Ssdp.Reply> roots = new LinkedHashMap<>();
                for (Ssdp.Reply reply: replies) if (onLink(adapter, reply.from().inet())) roots.putIfAbsent(reply.from(), reply);
                long now = System.nanoTime();
                Map<Ip, Future<Ssdp.Description>> pending = new LinkedHashMap<>();
                for (Ssdp.Reply reply: roots.values()) {
                    Described known = reply.location().isEmpty() ? null : DESCRIPTIONS.get(reply.location());
                    if (!reply.location().isEmpty() && (known == null || now - known.at() >= DESCRIPTION_TTL_NS) && pending.size() < MAX_DESCRIPTIONS)
                        pending.put(reply.from(), Threads.fanout().submit(() -> Ssdp.describe(source, reply.from(), reply.location(), timeoutMs)));
                }
                long deadline = System.nanoTime() + (timeoutMs + 250L) * 1_000_000L;
                try {
                    for (var entry: pending.entrySet()) {
                        Ssdp.Reply reply = roots.get(entry.getKey());
                        try {
                            long wait = Math.max(1, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()));
                            DESCRIPTIONS.put(reply.location(), new Described(entry.getValue().get(wait, TimeUnit.MILLISECONDS), System.nanoTime()));
                        } catch (ExecutionException | TimeoutException unavailable) {
                            LOGGER.debug(IT, "UPnP description unavailable at {}", reply.location(), unavailable);
                        }
                    }
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new CancellationException("UPnP description interrupted");
                } finally {
                    for (Future<Ssdp.Description> future: pending.values()) future.cancel(true);
                }
                List<Evidence> found = new ArrayList<>(roots.size());
                for (Ssdp.Reply reply: roots.values()) {
                    Described described = reply.location().isEmpty() ? null : DESCRIPTIONS.get(reply.location());
                    Evidence evidence = upnpEvidence(reply, described == null ? null : described.description());
                    if (evidence.announced()) found.add(evidence);
                }
                return List.copyOf(found);
            });
        } catch (CancellationException cancelled) {
            throw cancelled;
        } catch (RuntimeException busy) {
            LOGGER.debug(IT, "SSDP discovery skipped from {}", source, busy);
            return List.of();
        }
    }

    // TIPOS UPnP DE LA RAIZ, SUS SUBEQUIPOS Y SERVICIOS (O SOLO LOS DE LA RESPUESTA SI NO HAY DESCRIPCION) COMO SEÑALES.
    // EL FABRICANTE Y EL MODELO VAN AL MODELO Y friendlyName AL NOMBRE
    static Evidence upnpEvidence(Ssdp.Reply reply, Ssdp.Description description) {
        StringBuilder types = new StringBuilder(reply.st()).append(' ').append(reply.usn()).append(' ').append(reply.server());
        String model = "", name = "";
        if (description != null) {
            List<Ssdp.Description> devices = new ArrayList<>(List.of(description));
            for (int i = 0; i < devices.size() && i < 64; i++) {
                Ssdp.Description device = devices.get(i);
                types.append(' ').append(device.deviceType());
                for (Ssdp.Service service: device.services()) types.append(' ').append(service.serviceType());
                devices.addAll(device.devices());
            }
            String maker = description.manufacturer(), product = description.modelName();
            model = product.toLowerCase(Locale.ROOT).startsWith(maker.toLowerCase(Locale.ROOT)) ? product : (maker + ' ' + product).strip();
            name = description.friendlyName();
        }
        String text = types.toString().toLowerCase(Locale.ROOT);
        Set<HostEvidence.Signal> signals = EnumSet.noneOf(HostEvidence.Signal.class);
        if (text.contains("internetgatewaydevice") || text.contains("wandevice") || text.contains("wanconnectiondevice"))
            signals.add(HostEvidence.Signal.UPNP_GATEWAY);
        if (text.contains("wfadevice") || text.contains("wfawlanconfig")) signals.add(HostEvidence.Signal.WPS);
        if (text.contains("mediarenderer")) signals.add(HostEvidence.Signal.MEDIA_RENDERER);
        if (text.contains("mediaserver")) signals.add(HostEvidence.Signal.MEDIA_SERVER);
        if (text.contains("dial-multiscreen-org")) signals.add(HostEvidence.Signal.DIAL);
        if (text.contains("roku")) signals.add(HostEvidence.Signal.ROKU);
        if (text.contains("zoneplayer")) signals.add(HostEvidence.Signal.SONOS);
        if (text.contains("remotecontrolreceiver") || text.contains("maintvagent") || text.contains("webos-second-screen"))
            signals.add(HostEvidence.Signal.TV_REMOTE);
        return new Evidence(List.of(reply.from()), model, name, false, false, false, false, false, HostEvidence.Form.UNKNOWN, signals);
    }

    private record Probe(DatagramSocket socket, InetAddress group) {}
    private record UpnpKey(Ip source) {}
    private record ServicesKey(int ifIndex) {}
    private record Described(Ssdp.Description description, long at) {}
    // MODELO DE _device-info DE UN HOST ("" MIENTRAS NO RESPONDE) Y CUANDO SE PIDIO O LLEGO
    record Model(String model, long at) {}

    static final class Collector {
        private final Map<String, Seen> devices = new LinkedHashMap<>();
        private final Map<String, Set<Ip>> hostAddresses = new LinkedHashMap<>();
        private final Map<String, String> hostModels = new LinkedHashMap<>();
        private final Set<String> asked = new LinkedHashSet<>();
        private final BoundedCache<String, Model> models;

        // COLECTOR CON SU PROPIA MEMORIA DE MODELOS (PRUEBAS) O CON LA COMPARTIDA ENTRE RONDAS
        Collector() { this(new BoundedCache<>(256)); }
        Collector(BoundedCache<String, Model> models) { this.models = models; }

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
                            // CONTINUITY, CAST, AIRPLAY Y DEMAS NOMBRAN LA INSTANCIA CON EL NOMBRE VISIBLE ("iPhone de Ana", "Sala").
                            // ADB Y QUICK SHARE USAN UN IDENTIFICADOR, Y SU NOMBRE LLEGA EN EL TXT
                            boolean named = APPLE.contains(service) || ANNOUNCED.containsKey(service) && !UNNAMED.contains(ANNOUNCED.get(service));
                            if (named && seen.name.isEmpty()) seen.name = sanitize(visible(service, ptr.getTarget()));
                        }
                    } else if (record instanceof SRVRecord srv && serviceOfInstance(srv.getName()) != null) {
                        String service = serviceOfInstance(srv.getName());
                        Seen seen = device(srv.getName());
                        seen.service(service);
                        seen.host = key(srv.getTarget());
                        seen.fallback(source);
                        boolean modelHost = APPLE.contains(service) || AIRPLAY.equals(service) || RAOP.equals(service) || SMB.equals(service);
                        if (modelHost && asked.add(seen.host) && followUp != null && srv.getTarget().labels() > 1) {
                            // UN HOST YA PREGUNTADO HACE MENOS DE 10 MINUTOS NO SE VUELVE A PREGUNTAR: SU MODELO SALE DE LA MEMORIA
                            Model known = models.get(seen.host);
                            long now = System.nanoTime();
                            if (known != null && now - known.at() < MODEL_TTL_NS) {
                                if (!known.model().isEmpty()) hostModels.putIfAbsent(seen.host, known.model());
                            } else {
                                models.put(seen.host, new Model("", now));
                                try { followUp.accept(query(label(srv.getTarget()) + "." + DEVICE_INFO, Type.TXT)); }
                                catch (RuntimeException unusable) { /* UN HOST CON ETIQUETA ILEGAL NO DETIENE EL RESTO DEL PAQUETE. */ }
                            }
                        }
                    } else if (record instanceof TXTRecord txt && key(txt.getName()).endsWith("." + DEVICE_INFO)) {
                        String host = key(txt.getName()).substring(0, key(txt.getName()).length() - DEVICE_INFO.length()) + "local.";
                        for (byte[] text: txt.getStringsAsByteArrays()) {
                            String field = new String(text, StandardCharsets.UTF_8);
                            if (!field.regionMatches(true, 0, "model=", 0, 6)) continue;
                            String model = sanitize(field.substring(6));
                            hostModels.putIfAbsent(host, model);
                            if (!model.isEmpty()) models.put(host, new Model(model, System.nanoTime()));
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
                if (seen.ptr && (seen.connect || seen.pairing || seen.legacy || seen.quickShare || seen.apple || !seen.signals.isEmpty())) {
                    Set<Ip> addresses = seen.addresses.isEmpty() ? seen.fallback : seen.addresses;
                    // EL MODELO APPLE DECLARA EL FORMATO DE MAC, IPAD E IPHONE. QUICK SHARE LO DECLARA POR SI MISMO
                    DeviceKind apple = DeviceKind.apple(seen.model);
                    HostEvidence.Form form = seen.form != HostEvidence.Form.UNKNOWN ? seen.form
                            : apple == DeviceKind.LAPTOP ? HostEvidence.Form.LAPTOP : apple == DeviceKind.TABLET ? HostEvidence.Form.TABLET
                            : apple == DeviceKind.IPHONE ? HostEvidence.Form.PHONE : HostEvidence.Form.UNKNOWN;
                    out.add(new Evidence(List.copyOf(addresses), seen.model, seen.name, seen.connect, seen.pairing, seen.legacy,
                            seen.quickShare, seen.apple, form, seen.signals));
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
        final Set<HostEvidence.Signal> signals = EnumSet.noneOf(HostEvidence.Signal.class);
        String host, model = "", name = "";
        boolean ptr, connect, pairing, legacy, quickShare, apple;
        HostEvidence.Form form = HostEvidence.Form.UNKNOWN;

        void service(String service) {
            if (TLS_CONNECT.equals(service)) connect = true;
            else if (TLS_PAIRING.equals(service)) pairing = true;
            else if (LEGACY.equals(service)) legacy = true;
            else if (QUICK_SHARE.equals(service)) quickShare = true;
            else if (APPLE.contains(service)) apple = true;
            else if (ANNOUNCED.containsKey(service)) signals.add(ANNOUNCED.get(service));
        }

        void fallback(InetAddress address) {
            if (address != null && !address.isAnyLocalAddress() && !address.isMulticastAddress())
                fallback.add(Ip.of(address).unzoned());
        }

        void merge(Seen other) {
            addresses.addAll(other.addresses);
            fallback.addAll(other.fallback);
            signals.addAll(other.signals);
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

    // ADB: product_model/model Y given_name. QUICK SHARE: FORMATO Y NOMBRE EN n. CAST: md Y fn. AIRPLAY: model. RAOP: am.
    // HOMEKIT: md Y LA CATEGORIA ci (17 = CAMARA IP). IMPRESION Y ESCANEO: ty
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
            boolean model = switch (key) {
                case "product_model", "model" -> MOBILE.contains(service) || AIRPLAY.equals(service);
                case "md" -> CAST.equals(service) || HOMEKIT.equals(service);
                case "am" -> RAOP.equals(service);
                case "ty" -> PRINT_SCAN.contains(ANNOUNCED.get(service));
                default -> false;
            };
            if (model && seen.model.isEmpty()) seen.model = value;
            else if ((key.equals("given_name") || key.equals("fn") && CAST.equals(service)) && seen.name.isEmpty()) seen.name = value;
            else if (key.equals("ci") && HOMEKIT.equals(service) && value.equals("17")) seen.signals.add(HostEvidence.Signal.HOMEKIT_CAMERA);
        }
    }

    private static String service(Name name) {
        String value = key(name);
        return SERVICES.contains(value) ? value : null;
    }

    private static String serviceOfInstance(Name name) {
        String value = key(name);
        for (int i = 0; i < SUFFIXES.size(); i++) if (value.endsWith(SUFFIXES.get(i))) return SERVICES.get(i);
        return null;
    }

    private static String key(Name name) {
        return name == null ? "" : name.toString().toLowerCase(Locale.ROOT);
    }

    // RAOP NOMBRA LA INSTANCIA "<MAC>@<nombre>": EL NOMBRE VISIBLE ES LO QUE SIGUE A LA ARROBA
    private static String visible(String service, Name instance) {
        String label = label(instance);
        int at = label.indexOf('@');
        return RAOP.equals(service) && at >= 0 ? label.substring(at + 1) : label;
    }

    // PRIMERA ETIQUETA DEL NOMBRE DECODIFICADA EN UTF-8 (dnsjava ESCAPA ESPACIOS Y ACENTOS EN toString)
    private static String label(Name name) {
        if (name == null || name.labels() == 0) return "";
        byte[] raw = name.getLabel(0);
        return raw.length <= 1 ? "" : new String(raw, 1, raw.length - 1, StandardCharsets.UTF_8);
    }
}
