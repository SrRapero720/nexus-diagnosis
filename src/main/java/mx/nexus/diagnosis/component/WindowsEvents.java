package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.EventReport.Category;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.Registry;
import mx.nexus.diagnosis.nativebridge.Wevt;
import mx.nexus.diagnosis.support.Text;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Eventos de red del registro de Windows: lectura completa de una ventana y sondeo incremental por canal con marca de
 * agua. Clasifica cada evento por categoría con una explicación breve y emite un veredicto. Los canales deshabilitados
 * o ausentes se informan como tales, nunca como errores.
 */
public final class WindowsEvents {
    // VENTANA, TOPE POR CANAL Y LARGO MAXIMO DEL MENSAJE SANEADO
    /** Ventana predeterminada de la lectura completa: 24 horas. */
    public static final long DEFAULT_WINDOW_MS = 24 * 3_600_000L;
    /** Eventos que se conservan como máximo por canal. */
    public static final int DEFAULT_PER_CHANNEL = 200;
    private static final long HOUR_MS = 3_600_000L;
    private static final int MESSAGE_CHARS = 500;
    // UMBRALES DEL VEREDICTO: INCIDENTES EN LA ULTIMA HORA (MALO) Y POR CADA 24 h DE VENTANA (AMBAR)
    private static final int REPEATED_HOUR = 3, FREQUENT_PER_DAY = 6;
    private static final String SYSTEM = "System";
    // CLASE DE ADAPTADORES DE RED: Ndi\Service NOMBRA AL CONTROLADOR, QUE ES TAMBIEN SU FUENTE EN EL CANAL System
    private static final String NET_CLASS = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    private static final Pattern SERVICE_NAME = Pattern.compile("[A-Za-z0-9_.-]{1,64}");
    private static final Pattern DRIVER_INDEX = Pattern.compile("[0-9]{4}");
    private static final int IF_ETHERNET = 6, IF_WIFI = 71;

    // CANAL VIGILADO: PROVEEDORES QUE INTERESAN (VACIO = TODOS) E IDS INFORMATIVOS QUE SE CONSERVAN ADEMAS DE AVISOS Y ERRORES
    record Watch(String name, List<String> providers, Set<Integer> infoIds) {}

    static final List<Watch> CHANNELS = List.of(
            new Watch(SYSTEM, List.of("Tcpip", "NetBT", "Microsoft-Windows-Dhcp-Client", "Microsoft-Windows-DHCPv6-Client",
                    "Microsoft-Windows-DNS-Client", "Microsoft-Windows-NDIS", "Microsoft-Windows-WLAN-AutoConfig"), Set.of(4201, 4202)),
            new Watch("Microsoft-Windows-WLAN-AutoConfig/Operational", List.of(), Set.of(8001, 8003)),
            new Watch("Microsoft-Windows-Dhcp-Client/Admin", List.of(), Set.of(1007)),
            new Watch("Microsoft-Windows-Dhcpv6-Client/Admin", List.of(), Set.of()),
            new Watch("Microsoft-Windows-DNS-Client/Operational", List.of(), Set.of()),
            new Watch("Microsoft-Windows-NCSI/Operational", List.of(), Set.of(4041, 4042)),
            new Watch("Microsoft-Windows-NetworkProfile/Operational", List.of(), Set.of(10000, 10001, 10002)),
            new Watch("Microsoft-Windows-TCPIP/Operational", List.of(), Set.of()),
            new Watch("Microsoft-Windows-NDIS/Operational", List.of(), Set.of()));

    // CLASIFICACION DE UN EVENTO: CATEGORIA, EXPLICACION Y SI CUENTA COMO INCIDENTE (CAIDA DE ENLACE O FALLA DHCP)
    record Kind(Category category, String explanation, boolean incident) {}

    // IDS VERIFICADOS EN LOS MANIFIESTOS INSTALADOS (Get-WinEvent -ListProvider) Y EN LA TABLA DE MENSAJES DE netevent.dll
    private record Known(String provider, int id, Kind kind) {}

    private static final Map<String, Kind> KNOWN = new HashMap<>();
    private static final Map<String, Category> PROVIDERS = Map.of("tcpip", Category.TCPIP, "netbt", Category.OTHER,
            "microsoft-windows-dhcp-client", Category.DHCP, "microsoft-windows-dhcpv6-client", Category.DHCP,
            "microsoft-windows-dns-client", Category.DNS, "microsoft-windows-ndis", Category.LINK,
            "microsoft-windows-wlan-autoconfig", Category.WIFI, "microsoft-windows-ncsi", Category.CONNECTIVITY,
            "microsoft-windows-networkprofile", Category.PROFILE, "microsoft-windows-tcpip", Category.TCPIP);

    static {
        final String dhcp = "Microsoft-Windows-Dhcp-Client", dhcp6 = "Microsoft-Windows-DHCPv6-Client", dns = "Microsoft-Windows-DNS-Client",
                ndis = "Microsoft-Windows-NDIS", wlan = "Microsoft-Windows-WLAN-AutoConfig", ncsi = "Microsoft-Windows-NCSI",
                profile = "Microsoft-Windows-NetworkProfile";
        for (final Known known: List.of(
                new Known("Tcpip", 4198, new Kind(Category.IP_CONFLICT, "Conflicto de dirección IP: Windows deshabilitó la interfaz", false)),
                new Known("Tcpip", 4199, new Kind(Category.IP_CONFLICT, "Conflicto de dirección IP con otro equipo de la red", false)),
                new Known("Tcpip", 4201, new Kind(Category.LINK, "El adaptador se conectó a la red", false)),
                new Known("Tcpip", 4202, new Kind(Category.LINK, "El adaptador perdió la conexión y su configuración de red", true)),
                new Known("Tcpip", 4226, new Kind(Category.TCPIP, "Se alcanzó el límite de conexiones TCP simultáneas en curso", false)),
                new Known("Tcpip", 4227, new Kind(Category.TCPIP, "Conexión saliente rechazada: el puerto local se reutilizó demasiado pronto", false)),
                new Known("Tcpip", 4231, new Kind(Category.TCPIP, "Se agotaron los puertos TCP efímeros", false)),
                new Known("Tcpip", 4266, new Kind(Category.TCPIP, "Se agotaron los puertos UDP efímeros", false)),
                new Known("NetBT", 4307, new Kind(Category.OTHER, "NetBIOS sobre TCP/IP no pudo iniciarse", false)),
                new Known("NetBT", 4311, new Kind(Category.OTHER, "NetBIOS sobre TCP/IP no pudo iniciarse", false)),
                new Known("NetBT", 4319, new Kind(Category.OTHER, "Nombre NetBIOS duplicado en la red", false)),
                new Known("NetBT", 4321, new Kind(Category.OTHER, "Otro equipo impidió registrar el nombre NetBIOS", false)),
                new Known(dhcp, 1000, new Kind(Category.DHCP, "Se perdió la concesión DHCP de la dirección IP", true)),
                new Known(dhcp, 1001, new Kind(Category.DHCP, "El servidor DHCP no asignó una dirección", true)),
                new Known(dhcp, 1002, new Kind(Category.DHCP, "El servidor DHCP rechazó la concesión (DHCPNAK)", true)),
                new Known(dhcp, 1003, new Kind(Category.DHCP, "No se pudo renovar la concesión DHCP", true)),
                new Known(dhcp, 1005, new Kind(Category.IP_CONFLICT, "La dirección ofrecida por DHCP ya está en uso en la red", false)),
                new Known(dhcp, 1006, new Kind(Category.DHCP, "Falló la configuración automática de IP", true)),
                new Known(dhcp, 1007, new Kind(Category.DHCP, "Windows asignó una dirección automática (APIPA): no hubo respuesta DHCP", true)),
                new Known(dhcp, 1008, new Kind(Category.DHCP, "El cliente DHCP no pudo inicializar una interfaz", true)),
                new Known(dhcp, 50015, new Kind(Category.DHCP, "Se recibió un rechazo DHCP (NAK)", true)),
                new Known(dhcp, 50034, new Kind(Category.DHCP, "El cliente DHCP no pudo inicializar una interfaz", true)),
                new Known(dhcp6, 1000, new Kind(Category.DHCP, "Se perdió la concesión DHCPv6", true)),
                new Known(dhcp6, 1003, new Kind(Category.DHCP, "No se pudo renovar la concesión DHCPv6", true)),
                new Known(dhcp6, 1005, new Kind(Category.IP_CONFLICT, "La dirección DHCPv6 ya está en uso en la red", false)),
                new Known(dhcp6, 1008, new Kind(Category.DHCP, "El cliente DHCPv6 no pudo inicializar la interfaz", true)),
                new Known(dhcp6, 51044, new Kind(Category.DHCP, "El cliente DHCPv6 no pudo inicializar la interfaz", true)),
                new Known(dns, 1012, new Kind(Category.DNS, "No se pudo leer el archivo hosts", false)),
                new Known(dns, 1014, new Kind(Category.DNS, "Ningún servidor DNS respondió a tiempo una consulta", false)),
                new Known(dns, 1023, new Kind(Category.DNS, "La tabla de directivas de resolución de nombres está dañada", false)),
                new Known(dns, 8001, new Kind(Category.DNS, "El servicio Cliente DNS no pudo iniciarse", false)),
                new Known(dns, 8002, new Kind(Category.DNS, "El servicio Cliente DNS no pudo iniciarse", false)),
                new Known(ndis, 10033, new Kind(Category.LINK, "El adaptador no pudo inicializarse", true)),
                new Known(ndis, 10050, new Kind(Category.LINK, "No se pudo reiniciar el adaptador", true)),
                new Known(ndis, 10317, new Kind(Category.LINK, "El controlador del adaptador reportó una falla", true)),
                new Known(ndis, 10400, new Kind(Category.LINK, "El adaptador inició un restablecimiento (corte breve de red)", true)),
                new Known(wlan, 4003, new Kind(Category.WIFI, "Conectividad Wi-Fi limitada: Windows intenta recuperarla", false)),
                new Known(wlan, 8001, new Kind(Category.WIFI, "Conectado a la red Wi-Fi", false)),
                new Known(wlan, 8002, new Kind(Category.WIFI, "No se pudo conectar a la red Wi-Fi", false)),
                new Known(wlan, 8003, new Kind(Category.WIFI, "Desconectado de la red Wi-Fi", false)),
                new Known(wlan, 10000, new Kind(Category.WIFI, "No se pudo iniciar un módulo de extensibilidad WLAN", false)),
                new Known(wlan, 11002, new Kind(Category.WIFI, "Falló la asociación con el punto de acceso", false)),
                new Known(wlan, 11006, new Kind(Category.WIFI, "Falló la seguridad Wi-Fi (clave o cifrado)", false)),
                new Known(wlan, 12013, new Kind(Category.WIFI, "Falló la autenticación 802.1X", false)),
                new Known(ncsi, 4041, new Kind(Category.CONNECTIVITY, "La interfaz se desconectó", false)),
                new Known(ncsi, 4042, new Kind(Category.CONNECTIVITY, "Cambió la conectividad detectada (Internet, local o ninguna)", false)),
                new Known(profile, 10000, new Kind(Category.PROFILE, "Red conectada", false)),
                new Known(profile, 10001, new Kind(Category.PROFILE, "Red desconectada", false)),
                new Known(profile, 10002, new Kind(Category.PROFILE, "Cambió la categoría de la red", false))))
            KNOWN.put(key(known.provider(), known.id()), known.kind());
    }

    /** Resultado de un sondeo: el informe de toda la ventana retenida y los eventos llegados desde el sondeo anterior. */
    public record Update(EventReport report, List<EventReport.Event> fresh) {
        /** Copia la lista de eventos nuevos para que la actualización sea inmutable. */
        public Update {
            fresh = List.copyOf(fresh);
        }
    }

    // LA CONFIGURACION DE UN CANAL YA LEIDO (UNA LLAMADA RPC POR CANAL) SOLO SE CONSULTA CADA TANTOS SONDEOS O TRAS UN FALLO
    private static final int PRESENCE_EVERY = 10;

    private final long windowMs;
    private final int perChannel;
    private final Map<String, Wevt.Cursor> cursors = new HashMap<>();
    // HISTORIAL RETENIDO POR CANAL, DEL MAS NUEVO AL MAS VIEJO
    private final Map<String, List<EventReport.Event>> history = new HashMap<>();
    // CANALES CUYA ULTIMA LECTURA FALLO: EL SONDEO SIGUIENTE REVISA SI SIGUEN HABILITADOS
    private final Set<String> recheck = new HashSet<>();
    private Map<String, Category> drivers;
    private int polls;

    /** Crea un sondeo con la ventana de 24 horas y 200 eventos por canal. */
    public WindowsEvents() {
        this(DEFAULT_WINDOW_MS, DEFAULT_PER_CHANNEL);
    }

    /** Crea un sondeo que retiene {@code windowMs} de historial y hasta {@code perChannel} eventos por canal. */
    public WindowsEvents(final long windowMs, final int perChannel) {
        if (windowMs < HOUR_MS || windowMs > 30 * 24 * HOUR_MS) throw new IllegalArgumentException("Ventana fuera de rango.");
        if (perChannel < 1 || perChannel > 1_000) throw new IllegalArgumentException("Tope por canal fuera de rango.");
        this.windowMs = windowMs;
        this.perChannel = perChannel;
    }

    /** Lee los canales de red de los últimos {@code windowMs} con hasta {@code perChannel} eventos por canal. */
    public static EventReport read(final long windowMs, final int perChannel) {
        final long now = System.currentTimeMillis();
        final Map<String, Category> drivers = drivers();
        final List<EventReport.Channel> channels = new ArrayList<>();
        final List<EventReport.Event> events = new ArrayList<>();
        for (final Watch watch: CHANNELS) {
            final EventReport.Status blocked = blocked(watch.name());
            if (blocked != null) {
                channels.add(new EventReport.Channel(watch.name(), blocked, 0, 0, false));
                continue;
            }
            final List<EventReport.Event> read = new ArrayList<>();
            channels.add(full(watch, drivers, windowMs, perChannel, read));
            events.addAll(read);
        }
        return report(now, windowMs, channels, events);
    }

    /**
     * Sondeo periódico. La primera vez por canal lee toda la ventana y fija su marca de agua. Las siguientes solo leen lo
     * nuevo desde esa marca, lo suman al historial retenido y lo devuelven como {@code fresh}. Si un canal sigue habilitado
     * se revisa cada diez sondeos o tras una lectura fallida.
     */
    public synchronized Update poll() {
        final long now = System.currentTimeMillis();
        if (this.drivers == null) this.drivers = drivers();
        final boolean periodic = ++this.polls % PRESENCE_EVERY == 0;
        final List<EventReport.Channel> channels = new ArrayList<>();
        final List<EventReport.Event> fresh = new ArrayList<>();
        for (final Watch watch: CHANNELS) {
            final Predicate<Wevt.Entry> keep = entry -> matches(watch, this.drivers, entry.provider(), entry.id(), entry.level());
            Wevt.Cursor cursor = this.cursors.get(watch.name());
            final boolean check = cursor == null || periodic || this.recheck.remove(watch.name());
            final EventReport.Status blocked = check ? blocked(watch.name()) : null;
            final EventReport.Channel status;
            if (blocked != null) {
                // AL VOLVER A HABILITARSE EL CANAL SE RELEE SU VENTANA COMPLETA CON UN CURSOR NUEVO
                this.cursors.remove(watch.name());
                status = new EventReport.Channel(watch.name(), blocked, 0, 0, false);
            } else if (cursor == null) {
                // EL CURSOR NACE ANTES DE LA LECTURA COMPLETA: LO LLEGADO ENTRE AMBAS SE DEDUPLICA POR EventRecordID
                cursor = new Wevt.Cursor(watch.name());
                final List<EventReport.Event> read = new ArrayList<>();
                final EventReport.Channel seeded = full(watch, this.drivers, this.windowMs, this.perChannel, read);
                if (seeded.status() == EventReport.Status.READ) {
                    this.history.put(watch.name(), read);
                    final Wevt.Read first = cursor.poll(Wevt.MESSAGE, keep);
                    if (first.status() == Wevt.Status.OK) {
                        this.cursors.put(watch.name(), cursor);
                        merge(watch.name(), first.entries());
                    }
                }
                status = seeded;
            } else {
                final Wevt.Read next = cursor.poll(Wevt.MESSAGE, keep);
                if (next.status() == Wevt.Status.OK) fresh.addAll(merge(watch.name(), next.entries()));
                else this.recheck.add(watch.name());
                status = new EventReport.Channel(watch.name(), status(next.status()), next.code(), next.entries().size(), next.truncated());
            }
            // UN CANAL QUE DEJA DE LEERSE CONSERVA SU HISTORIAL HASTA QUE ENVEJECE
            final List<EventReport.Event> kept = this.history.computeIfAbsent(watch.name(), name -> new ArrayList<>());
            kept.removeIf(event -> event.at() < now - this.windowMs);
            while (kept.size() > this.perChannel) kept.removeLast();
            channels.add(new EventReport.Channel(status.name(), status.status(), status.code(), kept.size(), status.truncated()));
        }
        final List<EventReport.Event> all = new ArrayList<>();
        for (final List<EventReport.Event> events: this.history.values()) all.addAll(events);
        fresh.sort(Comparator.comparingLong(EventReport.Event::at).reversed());
        return new Update(report(now, this.windowMs, channels, all), fresh);
    }

    // SUMA LOS EVENTOS NUEVOS (DEL MAS VIEJO AL MAS NUEVO) AL FRENTE DEL HISTORIAL SIN DUPLICAR. DEVUELVE LOS QUE ENTRARON
    private List<EventReport.Event> merge(final String channel, final List<Wevt.Entry> oldestFirst) {
        final List<EventReport.Event> kept = this.history.computeIfAbsent(channel, name -> new ArrayList<>());
        final Set<Long> known = new HashSet<>();
        for (final EventReport.Event event: kept) known.add(event.recordId());
        final List<EventReport.Event> added = new ArrayList<>();
        for (final Wevt.Entry entry: oldestFirst) {
            if (!known.add(entry.recordId())) continue;
            final EventReport.Event event = event(entry, this.drivers);
            kept.addFirst(event);
            added.add(event);
        }
        return added;
    }

    // ESTADO DE UN CANAL QUE NO SE PUEDE LEER (SIN API, AUSENTE, DESHABILITADO O SIN PERMISO). Null SI SE PUEDE LEER
    private static EventReport.Status blocked(final String channel) {
        if (!Wevt.available()) return EventReport.Status.UNAVAILABLE;
        return switch (Wevt.presence(channel)) {
            case ABSENT -> EventReport.Status.ABSENT;
            case DISABLED -> EventReport.Status.DISABLED;
            case DENIED -> EventReport.Status.DENIED;
            case ENABLED, UNKNOWN -> null;
        };
    }

    // LECTURA COMPLETA DE UN CANAL LEGIBLE: DEL MAS NUEVO HASTA EL BORDE DE LA VENTANA CON EL FILTRO JAVA. UN XPATH CON
    // PROVEEDOR Y timediff HACIA QUE EL SERVICIO EVALUARA EL CANAL ENTERO. LLENA out Y DEVUELVE EL ESTADO DEL CANAL
    private static EventReport.Channel full(final Watch watch, final Map<String, Category> drivers, final long windowMs,
                                            final int perChannel, final List<EventReport.Event> out) {
        final Wevt.Read read = Wevt.window(watch.name(), System.currentTimeMillis() - windowMs, perChannel, Wevt.MESSAGE,
                entry -> matches(watch, drivers, entry.provider(), entry.id(), entry.level()));
        for (final Wevt.Entry entry: read.entries()) out.add(event(entry, drivers));
        return new EventReport.Channel(watch.name(), status(read.status()), read.code(), out.size(), read.truncated());
    }

    private static EventReport.Status status(final Wevt.Status status) {
        return switch (status) {
            case OK -> EventReport.Status.READ;
            case ABSENT -> EventReport.Status.ABSENT;
            case DENIED -> EventReport.Status.DENIED;
            case INVALID_QUERY, FAILED -> EventReport.Status.FAILED;
            case UNAVAILABLE -> EventReport.Status.UNAVAILABLE;
        };
    }

    private static EventReport.Event event(final Wevt.Entry entry, final Map<String, Category> drivers) {
        final Kind kind = classify(entry.provider(), entry.id(), entry.level(), drivers);
        return new EventReport.Event(entry.channel(), entry.recordId(), entry.atMillis(), entry.level(), entry.provider(), entry.id(),
                kind.category(), kind.explanation(), kind.incident(), sanitize(entry.message()));
    }

    // FILTRO DE UN CANAL PARA LA LECTURA COMPLETA Y EL SONDEO: AVISOS Y ERRORES (MAS LOS IDS INFORMATIVOS) DE SUS PROVEEDORES
    // Y EN System TODO LO QUE ESCRIBEN LOS CONTROLADORES DE RED. LOS NOMBRES SE COMPARAN SIN DISTINGUIR MAYUSCULAS
    static boolean matches(final Watch watch, final Map<String, Category> drivers, final String provider, final int id, final int level) {
        final String name = provider == null ? "" : provider.toLowerCase(Locale.ROOT);
        if (SYSTEM.equals(watch.name()) && drivers.containsKey(name)) return true;
        if (!watch.providers().isEmpty() && watch.providers().stream().noneMatch(name::equalsIgnoreCase)) return false;
        return level >= 1 && level <= 3 || watch.infoIds().contains(id);
    }

    // CATEGORIA Y EXPLICACION: ID CONOCIDO, CONTROLADOR DE RED, RANGO DE REGISTRO DNS O EL PROVEEDOR CON SU NIVEL
    static Kind classify(final String provider, final int id, final int level, final Map<String, Category> drivers) {
        final String name = provider == null ? "" : provider.toLowerCase(Locale.ROOT);
        final Kind known = KNOWN.get(key(name, id));
        if (known != null) return known;
        final Category driver = drivers.get(name);
        if (driver != null) return level >= 1 && level <= 3
                ? new Kind(driver, "El controlador del adaptador reportó una falla o pérdida de enlace", true)
                : new Kind(driver, "Aviso del controlador del adaptador", false);
        if ("microsoft-windows-dns-client".equals(name) && id >= 8003 && id <= 8038)
            return new Kind(Category.DNS, "Falló el registro dinámico del equipo en DNS", false);
        final Category category = PROVIDERS.getOrDefault(name, Category.OTHER);
        final String prefix = switch (level) {
            case 1 -> "Evento crítico";
            case 2 -> "Error";
            case 3 -> "Advertencia";
            default -> "Evento";
        };
        return new Kind(category, prefix + " de " + category.label(), false);
    }

    // CONTROLADORES DE ADAPTADORES ETHERNET Y WI-FI (*IfType 6 Y 71) SEGUN EL REGISTRO. SU SERVICIO ES SU FUENTE DE EVENTOS
    static Map<String, Category> drivers() {
        final Map<String, Category> out = new LinkedHashMap<>();
        final List<String> keys = Registry.keys(Registry.HKLM, NET_CLASS);
        if (keys == null) return out;
        for (final String key: keys) {
            if (!DRIVER_INDEX.matcher(key).matches()) continue;
            final String service = Registry.sz(Registry.HKLM, NET_CLASS + '\\' + key + "\\Ndi", "Service");
            final Integer type = Registry.dword(Registry.HKLM, NET_CLASS + '\\' + key, "*IfType");
            if (service == null || type == null || !SERVICE_NAME.matcher(service).matches()) continue;
            if (type == IF_ETHERNET) out.putIfAbsent(service.toLowerCase(Locale.ROOT), Category.LINK);
            else if (type == IF_WIFI) out.putIfAbsent(service.toLowerCase(Locale.ROOT), Category.WIFI);
        }
        return out;
    }

    // CONTEOS POR CATEGORIA Y VEREDICTO: INCIDENTES REPETIDOS EN LA ULTIMA HORA (MALO), ERRORES EN LA ULTIMA HORA O
    // INCIDENTES FRECUENTES EN LA VENTANA (AMBAR), O BUENO
    static EventReport report(final long now, final long windowMs, final List<EventReport.Channel> channels,
                              final List<EventReport.Event> events) {
        final List<EventReport.Event> sorted = new ArrayList<>(events);
        sorted.sort(Comparator.comparingLong(EventReport.Event::at).reversed());
        final Map<Category, int[]> tally = new EnumMap<>(Category.class);
        int errorsHour = 0, linkHour = 0, dhcpHour = 0, linkTotal = 0, dhcpTotal = 0;
        EventReport.Event latestError = null;
        for (final EventReport.Event event: sorted) {
            final boolean hour = event.at() >= now - HOUR_MS;
            final int[] counts = tally.computeIfAbsent(event.category(), category -> new int[5]);
            counts[0]++;
            if (event.error()) counts[1]++;
            if (event.level() == 3) counts[2]++;
            if (hour) counts[3]++;
            if (event.incident()) counts[4]++;
            if (hour && event.error()) {
                errorsHour++;
                if (latestError == null) latestError = event;
            }
            if (event.incident() && event.category() == Category.LINK) {
                linkTotal++;
                if (hour) linkHour++;
            }
            if (event.incident() && event.category() == Category.DHCP) {
                dhcpTotal++;
                if (hour) dhcpHour++;
            }
        }
        final List<EventReport.Count> counts = new ArrayList<>();
        for (final Map.Entry<Category, int[]> item: tally.entrySet()) {
            final int[] c = item.getValue();
            counts.add(new EventReport.Count(item.getKey(), c[0], c[1], c[2], c[3], c[4]));
        }
        final long hours = Math.max(1, windowMs / HOUR_MS), frequent = FREQUENT_PER_DAY * Math.max(1, hours / 24);
        final String span = hours < 48 ? hours + " h" : hours / 24 + " días";
        final State state;
        final String verdict;
        if (channels.stream().noneMatch(channel -> channel.status() == EventReport.Status.READ)) {
            state = State.NEUTRAL;
            verdict = channels.stream().allMatch(channel -> channel.status() == EventReport.Status.UNAVAILABLE)
                    ? "El registro de eventos de Windows no está disponible" : "No se pudo leer ningún canal de eventos de red";
        } else if (linkHour >= REPEATED_HOUR) {
            state = State.BAD;
            verdict = "Caídas o reinicios del enlace repetidos: " + linkHour + " en la última hora";
        } else if (dhcpHour >= REPEATED_HOUR) {
            state = State.BAD;
            verdict = "Fallas DHCP repetidas: " + dhcpHour + " en la última hora";
        } else if (errorsHour > 0) {
            state = State.AMBER;
            verdict = errorsHour + (errorsHour == 1 ? " error de red" : " errores de red") + " en la última hora. Último: "
                    + latestError.explanation();
        } else if (linkTotal >= frequent) {
            state = State.AMBER;
            verdict = "Caídas del enlace frecuentes: " + linkTotal + " en " + span;
        } else if (dhcpTotal >= frequent) {
            state = State.AMBER;
            verdict = "Fallas DHCP frecuentes: " + dhcpTotal + " en " + span;
        } else {
            state = State.GOOD;
            verdict = sorted.isEmpty() ? "Sin eventos de red relevantes" : "Sin errores de red en la última hora";
        }
        return new EventReport(now, windowMs, channels, sorted, counts, state, verdict);
    }

    // QUITA CONTROLES Y CARACTERES DE FORMATO, COLAPSA ESPACIOS Y ACOTA EL LARGO DEL MENSAJE DE WINDOWS (SUS INSERTOS
    // TRAEN NOMBRES DE RED, SSID Y TEXTO DE CONTROLADORES)
    static String sanitize(final String message) {
        final String clean = Text.clean(message, MESSAGE_CHARS);
        return clean.length() >= MESSAGE_CHARS ? clean + '…' : clean;
    }

    private static String key(final String provider, final int id) {
        return provider.toLowerCase(Locale.ROOT) + '|' + id;
    }
}
