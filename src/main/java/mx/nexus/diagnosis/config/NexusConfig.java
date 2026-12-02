package mx.nexus.diagnosis.config;

import me.srrapero720.waterconfig.ConfigSpec;
import me.srrapero720.waterconfig.WaterConfig;
import me.srrapero720.waterconfig.api.Control;
import me.srrapero720.waterconfig.api.annotations.Comment;
import me.srrapero720.waterconfig.api.annotations.ListConditions;
import me.srrapero720.waterconfig.api.annotations.NumberConditions;
import me.srrapero720.waterconfig.api.annotations.Spec;
import me.srrapero720.waterconfig.api.annotations.StringConditions;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.Type;

import java.lang.reflect.Field;
import java.net.URI;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Configuración de NeXus administrada por waterconfig en {@code settings.toml}.
 * Los grupos estáticos son los valores vivos; las copias son borradores que solo se publican con {@link Draft#apply}.
 */
@Spec(value = NexusConfig.NAME, format = WaterConfig.FORMAT_TOML)
public final class NexusConfig {
    /** Nombre de la especificación y del archivo {@code settings.toml}. */
    public static final String NAME = "settings";
    /** Plazo tras el cual un cambio guardado ya debe estar escrito: un tick de 5 s del worker de waterconfig más margen. */
    public static final long SAVE_WINDOW_MS = 6_000;
    private static final Marker IT = MarkerManager.getMarker(NexusConfig.class.getSimpleName());
    // APLICAR Y COPIAR COMPARTEN ESTE CANDADO: NINGUNA COPIA VE UN GRUPO A MEDIO ESCRIBIR
    private static final Object LOCK = new Object();

    @Spec.Field public static final Background BACKGROUND = new Background();
    @Spec.Field public static final Ping PING = new Ping();
    @Spec.Field public static final Trace TRACE = new Trace();
    @Spec.Field public static final Vpn VPN = new Vpn();
    @Spec.Field public static final Bandwidth BANDWIDTH = new Bandwidth();
    @Spec.Field public static final Wifi WIFI = new Wifi();
    @Spec.Field public static final Lookup DNS = new Lookup();
    @Spec.Field public static final Ipv6 IPV6 = new Ipv6();
    @Spec.Field public static final Monitor MONITOR = new Monitor();
    @Spec.Field public static final Timeouts TIMEOUTS = new Timeouts();
    @Spec.Field public static final Lan LAN = new Lan();
    @Spec.Field public static final BandwidthTiming BANDWIDTH_TIMING = new BandwidthTiming();
    @Spec.Field public static final Deep DEEP = new Deep();

    /** Grupos declarados, en el orden del archivo, con etiquetas, unidades y límites leídos de sus anotaciones. */
    public static final List<Group> GROUPS = groups();

    private NexusConfig() {}

    /**
     * Carga {@code settings.toml} de la carpeta indicada y deja que waterconfig persista los campos marcados.
     * Solo lo invoca la interfaz; el helper y el modo de captura usan los valores de código.
     */
    public static void register(Path directory) {
        try {
            WaterConfig.setPath(directory);
            WaterConfig.init();
            ConfigSpec spec;
            try {
                spec = WaterConfig.registerBlocking(NexusConfig.class);
            } catch (RuntimeException selfConfig) {
                // UN waterconfig.toml DAÑADO ABORTA ANTES DE CREAR settings.toml; EL REINTENTO REGISTRA settings SIN RELEERLO
                if (WaterConfig.spec(NAME, false) != null) throw selfConfig;
                LOGGER.warn(IT, "waterconfig self-configuration failed; retrying the settings registration once", selfConfig);
                spec = WaterConfig.registerBlocking(NexusConfig.class);
            }
            // WATERCONFIG YA REPUSO CADA CAMPO FUERA DE RANGO; UN GRUPO QUE ROMPE UNA REGLA PROPIA VUELVE COMPLETO A SU VALOR DE CODIGO
            for (Group group: GROUPS) {
                group.live().normalize();
                String error = group.live().error();
                if (error.isEmpty()) continue;
                LOGGER.warn(IT, "Settings group {} restored to defaults: {}", group.name(), error);
                for (Entry entry: group.entries()) spec.findField(entry.id()).reset();
                group.live().normalize();
            }
            LOGGER.info(IT, "Settings loaded from {}", spec.path());
        } catch (RuntimeException failure) {
            LOGGER.error(IT, "Settings could not be loaded; using defaults", failure);
        }
    }

    /** Verdadero si settings.toml está cargado y no queda ningún cambio pendiente de escribir. */
    public static boolean saved() {
        ConfigSpec spec = WaterConfig.spec(NAME, false);
        return spec != null && !spec.isDirty();
    }

    /** Campo por su identificador de waterconfig ({@code grupo.campo}), o null si no existe. */
    public static Entry entry(String id) {
        for (Group group: GROUPS)
            for (Entry entry: group.entries())
                if (entry.id().equals(id)) return entry;
        return null;
    }

    /** Grupo declarado para el tipo de ajustes indicado. */
    public static Group group(Class<? extends Holder> type) {
        for (Group group: GROUPS) if (group.live().getClass() == type) return group;
        throw new IllegalArgumentException("Undeclared settings group: " + type.getName());
    }

    // LEE LAS MISMAS ANOTACIONES QUE WATERCONFIG; FUNCIONA AUNQUE EL ARCHIVO NO SE HAYA REGISTRADO
    private static List<Group> groups() {
        List<Group> groups = new ArrayList<>();
        try {
            for (Field declared: NexusConfig.class.getDeclaredFields()) {
                if (!declared.isAnnotationPresent(Spec.Field.class)) continue;
                Class<?> type = declared.getType();
                String name = type.getAnnotation(Spec.class).value();
                List<Entry> entries = new ArrayList<>();
                for (Field field: type.getDeclaredFields()) {
                    Spec.Field spec = field.getAnnotation(Spec.Field.class);
                    if (spec == null) continue;
                    NumberConditions number = field.getAnnotation(NumberConditions.class);
                    ListConditions list = field.getAnnotation(ListConditions.class);
                    int min = number != null ? number.minInt() : list != null && !list.allowEmpty() ? 1 : 0;
                    int max = number != null ? number.maxInt() : list != null ? list.limit() : Integer.MAX_VALUE;
                    entries.add(new Entry(name + "." + field.getName(), field.getAnnotationsByType(Comment.class)[0].value()[0],
                            spec.suffix(), min, max, field));
                }
                groups.add(new Group(name, type.getAnnotationsByType(Comment.class)[0].value()[0], (Holder) declared.get(null),
                        List.copyOf(entries)));
            }
        } catch (IllegalAccessException unreachable) {
            throw new IllegalStateException(unreachable);
        }
        return List.copyOf(groups);
    }

    /** Grupo declarado: tabla TOML, etiqueta, instancia viva y campos en orden de declaración. */
    public record Group(String name, String label, Holder live, List<Entry> entries) {}

    /** Campo editable con su identificador de waterconfig, etiqueta, unidad y límites de valor o de tamaño de lista. */
    public record Entry(String id, String label, String unit, int min, int max, Field field) {
        /** Verdadero cuando min y max acotan un entero o el tamaño de una lista. */
        public boolean bounded() {
            return field.getType() == int.class || field.getType() == List.class;
        }

        /** Valor de este campo en el grupo indicado. */
        public Object value(Holder holder) {
            try {
                return field.get(holder);
            } catch (IllegalAccessException unreachable) {
                throw new IllegalStateException(unreachable);
            }
        }

        /** Escribe el valor en el grupo indicado; una lista se guarda como copia inmutable. */
        public void value(Holder holder, Object value) {
            try {
                field.set(holder, value instanceof List<?> list ? Collections.unmodifiableList(new ArrayList<>(list)) : value);
            } catch (IllegalAccessException unreachable) {
                throw new IllegalStateException(unreachable);
            }
        }
    }

    /** Grupo editable de ajustes; cualquier copia es un borrador independiente de los valores vivos. */
    public abstract static sealed class Holder permits Background, Ping, Trace, Vpn, Bandwidth, Wifi, Lookup, Ipv6, Monitor,
            Timeouts, Lan, BandwidthTiming, Deep {
        /** Copia independiente de este grupo. */
        @SuppressWarnings("unchecked")
        public final <T extends Holder> T copy() {
            try {
                Holder copy = getClass().getDeclaredConstructor().newInstance();
                synchronized (LOCK) {
                    for (Entry entry: group(getClass()).entries()) entry.value(copy, entry.value(this));
                }
                return (T) copy;
            } catch (ReflectiveOperationException unreachable) {
                throw new IllegalStateException(unreachable);
            }
        }

        /** Primer problema de validación en español, o cadena vacía si el grupo es válido. */
        public final String error() {
            Group group = group(getClass());
            for (Entry entry: group.entries()) {
                Object value = entry.value(this);
                String field = group.label() + " · " + entry.label();
                if (value == null) return field + ": falta el valor.";
                if (!entry.bounded()) continue;
                int measure = value instanceof List<?> list ? list.size() : (Integer) value;
                if (measure >= entry.min() && measure <= entry.max()) continue;
                return value instanceof List<?> ? field + ": usa entre " + entry.min() + " y " + entry.max() + " elementos."
                        : field + ": ingresa un valor entre " + entry.min() + " y " + entry.max()
                        + (entry.unit().isEmpty() ? "" : " " + entry.unit()) + ".";
            }
            return rules();
        }

        // AJUSTA EL FORMATO ANTES DE VALIDAR: LAS LISTAS QUEDAN COMO COPIAS INMUTABLES
        void normalize() {
            for (Entry entry: group(getClass()).entries())
                if (entry.field().getType() == List.class && entry.value(this) != null) entry.value(this, entry.value(this));
        }

        // REGLAS QUE LAS ANOTACIONES NO EXPRESAN; LOS NULOS Y RANGOS YA SE COMPROBARON
        String rules() {
            return "";
        }

        @Override
        public final boolean equals(Object other) {
            if (other == null || other.getClass() != getClass()) return false;
            for (Entry entry: group(getClass()).entries())
                if (!Objects.equals(entry.value(this), entry.value((Holder) other))) return false;
            return true;
        }

        @Override
        public final int hashCode() {
            int hash = getClass().hashCode();
            for (Entry entry: group(getClass()).entries()) hash = 31 * hash + Objects.hashCode(entry.value(this));
            return hash;
        }
    }

    /** Familia IP de una prueba. */
    public enum Family { IPv4, IPv6 }

    /** Protocolo de la prueba de ancho de banda: iperf3 contra un servidor o descarga/subida HTTP contra una URL. */
    public enum Protocol {
        HTTP("HTTP"), IPERF("iPerf");

        private final String label;

        Protocol(String label) {
            this.label = label;
        }

        /** Nombre visible del protocolo. */
        public String label() {
            return label;
        }
    }

    /** Ajustes del segundo plano. */
    @Spec(value = "background", disableStatic = true)
    @Comment("Segundo plano")
    public static final class Background extends Holder {
        @Spec.Field(control = Control.CHECKBOX)
        @Comment({"Escáner persistente", "Sigue midiendo ping, traceroute y eventos de red con la ventana cerrada"})
        public volatile boolean scanner = false;

        @Spec.Field(control = Control.CHECKBOX)
        @Comment({"MCP en segundo plano", "Sin diagnósticos, solo espera a los agentes autorizados"})
        public volatile boolean mcp = false;

        @Spec.Field(suffix = "s")
        @Comment("Intervalo de ping")
        @NumberConditions(minInt = 1, maxInt = 300)
        public volatile int pingSec = 5;

        @Spec.Field(suffix = "min")
        @Comment("Intervalo de traceroute")
        @NumberConditions(minInt = 1, maxInt = 60)
        public volatile int traceMin = 5;

        /** Verdadero si alguna opción mantiene a NeXus en segundo plano. */
        public boolean enabled() {
            return this.scanner || this.mcp;
        }
    }

    /** Ajustes de ping. */
    @Spec(value = "ping", disableStatic = true)
    @Comment("Ping")
    public static final class Ping extends Holder {
        @Spec.Field
        @Comment("Host / IP destino")
        @StringConditions(allowEmpty = false)
        public volatile String host = Endpoint.PING.host();

        @Spec.Field(suffix = "paquetes")
        @Comment("Nº de paquetes")
        @NumberConditions(minInt = 2, maxInt = 10_000)
        public volatile int count = 100;

        @Spec.Field(suffix = "ms")
        @Comment("Intervalo")
        @NumberConditions(minInt = 200, maxInt = 3_600_000)
        public volatile int intervalMs = 1000;

        @Spec.Field(suffix = "ms")
        @Comment("Tiempo de espera")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int timeoutMs = 2000;

        @Spec.Field(control = Control.SEGMENTED)
        @Comment("Familia IP")
        public volatile Family family = Family.IPv4;

        @Override
        String rules() {
            return Endpoint.validHost(host) ? "" : "El destino de Ping debe ser una IP válida o un nombre de host.";
        }
    }

    /** Ajustes de traceroute. */
    @Spec(value = "traceroute", disableStatic = true)
    @Comment("Traceroute")
    public static final class Trace extends Holder {
        @Spec.Field
        @Comment("Host / IP destino")
        @StringConditions(allowEmpty = false)
        public volatile String host = Endpoint.TRACE.host();

        @Spec.Field(suffix = "saltos")
        @Comment("Máx. saltos")
        @NumberConditions(minInt = 1, maxInt = 255)
        public volatile int maxHops = 30;

        @Spec.Field(control = Control.CHECKBOX)
        @Comment("Resolver nombres de host (DNS inverso)")
        public volatile boolean resolve = false;

        @Spec.Field(control = Control.SEGMENTED)
        @Comment("Familia IP")
        public volatile Family family = Family.IPv4;

        @Override
        String rules() {
            return Endpoint.validHost(host) ? "" : "El destino de traceroute debe ser una IP válida o un nombre de host.";
        }
    }

    /** Ajustes del descubrimiento VPN. */
    @Spec(value = "vpn", disableStatic = true)
    @Comment("Descubrimiento VPN")
    public static final class Vpn extends Holder {
        @Spec.Field
        @Comment({"Redes y destinos adicionales detrás de la VPN",
                "Prefijos IPv4 privados o IPv6 GUA/ULA separados por comas; hasta ocho"})
        public volatile String networks = "";

        /** Redes declaradas, enmascaradas y sin repetir; lanza IllegalArgumentException con el motivo en español. */
        public List<Prefix> cidrs() {
            if (networks.isBlank()) return List.of();
            Set<Prefix> result = new LinkedHashSet<>();
            for (String network: networks.split("[,;\\s]+")) {
                Prefix prefix = Prefix.parse(network);
                Ip address = prefix == null ? null : Ip.parse(network.substring(0, network.indexOf('/')));
                // IPV6: GLOBAL O ULA (fc00::/7) SIN ZONA DESDE /16, NUNCA MAPEADA (::ffff:a.b.c.d ES UNA IPV4 DISFRAZADA);
                // IPV4: RFC 1918 (NO CGNAT) ENTRE /8 Y /32
                boolean valid = address != null && (address.v6()
                        ? address.zone() == 0 && !address.v4Mapped() && (address.global() || address.scope() == Ip.Scope.PRIVATE) && prefix.length() >= 16
                        : address.scope() == Ip.Scope.PRIVATE && prefix.length() >= 8);
                if (!valid)
                    throw new IllegalArgumentException("Usa prefijos IPv4 privados o IPv6 GUA/ULA; en IPv6 solo se sondean destinos conocidos o /128 explícitos.");
                result.add(prefix);
            }
            if (result.size() > 8) throw new IllegalArgumentException("Se admiten hasta ocho redes VPN adicionales.");
            return List.copyOf(result);
        }

        @Override
        String rules() {
            try {
                cidrs();
                return "";
            } catch (IllegalArgumentException invalid) {
                return invalid.getMessage();
            }
        }
    }

    /** Ajustes de ancho de banda. */
    @Spec(value = "bandwidth", disableStatic = true)
    @Comment("Ancho de banda")
    public static final class Bandwidth extends Holder {
        /** Límites de reintentos por fase que también aplica la medición. */
        public static final int RETRIES_MIN = 0, RETRIES_MAX = 5;

        @Spec.Field
        @Comment({"Servidor de prueba", "IP o nombre del servidor iPerf, o la URL de descarga HTTP"})
        @StringConditions(allowEmpty = false)
        public volatile String host = Endpoint.IPERF_QRO.host();

        @Spec.Field
        @Comment({"Puerto iPerf", "Solo aplica a iPerf; HTTP toma el puerto de su URL"})
        @NumberConditions(minInt = 1, maxInt = 65_535)
        public volatile int port = Endpoint.IPERF_PORT;

        @Spec.Field(control = Control.SEGMENTED)
        @Comment("Protocolo")
        public volatile Protocol protocol = Protocol.IPERF;

        @Spec.Field(suffix = "s")
        @Comment({"Duración total", "iPerf mide descarga y subida en mitades iguales: requiere un valor par"})
        @NumberConditions(minInt = 4, maxInt = 300)
        public volatile int durationSec = 16;

        @Spec.Field(suffix = "reintentos")
        @Comment({"Reintentos máximos por fase", "0 desactiva; adicionales al intento inicial"})
        @NumberConditions(minInt = RETRIES_MIN, maxInt = RETRIES_MAX)
        public volatile int retries = 2;

        @Spec.Field(control = Control.SEGMENTED)
        @Comment("Familia IP")
        public volatile Family family = Family.IPv4;

        /** Nombre visible del servidor: el servidor iPerf predefinido con el mismo host y puerto, o el propio host. */
        public String label() {
            Endpoint preset = protocol == Protocol.IPERF ? Endpoint.iperf(host, port) : null;
            return preset == null ? host : preset.name();
        }

        @Override
        String rules() {
            if (host.length() > 2048) return "El destino de ancho de banda supera 2048 caracteres.";
            boolean http = protocol == Protocol.HTTP;
            if (!http && !Endpoint.validHost(host))
                return "El servidor iPerf debe ser una IP válida o un nombre de host.";
            if (http) {
                try {
                    URI uri = URI.create(host.startsWith("http://") || host.startsWith("https://") ? host : "http://" + host);
                    // UNA IPV6 LITERAL VA ENTRE CORCHETES EN LA URL ([2001:db8::1]); EL HOST SE VALIDA SIN ELLOS
                    if (uri.getHost() == null || !Endpoint.validHost(uri.getHost().replaceAll("^\\[|]$", "")) || uri.getUserInfo() != null
                            || uri.getPort() == 0 || uri.getPort() > 65535 || uri.getFragment() != null)
                        return "El servidor HTTP debe ser una dirección HTTP/HTTPS válida, con puerto entre 1 y 65535.";
                } catch (IllegalArgumentException e) {
                    return "El servidor HTTP debe ser una dirección HTTP/HTTPS válida.";
                }
            }
            return http || (durationSec & 1) == 0 ? "" : "La duración de iPerf debe ser par para medir descarga y subida por igual.";
        }
    }

    /** Ajustes de Wi-Fi. */
    @Spec(value = "wifi", disableStatic = true)
    @Comment("Wi-Fi")
    public static final class Wifi extends Holder {
        @Spec.Field(suffix = "s")
        @Comment({"Intervalo de actualización", "Consulta la caché WLAN de Windows; no fuerza un escaneo del espectro"})
        @NumberConditions(minInt = 1, maxInt = 5)
        public volatile int refreshSec = 1;
    }

    /** Ajustes de la comprobación DNS. */
    @Spec(value = "dns", disableStatic = true)
    @Comment("Comprobación DNS")
    public static final class Lookup extends Holder {
        @Spec.Field
        @Comment("Nombre de host a comprobar")
        @StringConditions(allowEmpty = false)
        public volatile String hostname = Endpoint.DNS_ANCHOR.host();

        // CADA ENTRADA ES UN RESOLUTOR CON UNO O MAS SERVIDORES; settings.toml LO GUARDA COMO "Nombre; IP, IP" (DnsCodec)
        @Spec.Field
        @Comment({"Servidores DNS de comprobación", "Cada entrada es \"Nombre; IP\" o \"Nombre; IP, IP, ...\""})
        @ListConditions(allowEmpty = false, unique = true, limit = 32)
        public volatile List<Dns> resolvers = Dns.ANCHORS.stream().map(anchor -> Dns.of(anchor.name(), List.of(anchor.primary(false)))).toList();

        @Spec.Field(control = Control.TAG_INPUT)
        @Comment("Registros a comprobar")
        @ListConditions(allowEmpty = false, unique = true, limit = 16)
        public volatile List<String> records = List.of("A", "AAAA", "NS");

        @Override
        String rules() {
            if (!Endpoint.validHost(hostname)) return "El nombre a comprobar por DNS no es válido.";
            // LA IDENTIDAD UNE ZONAS E IPV6 MAPEADAS: ::ffff:1.1.1.1 REPITE A 1.1.1.1 AUNQUE ESTE EN OTRO RESOLUTOR
            Set<Ip> ips = new HashSet<>();
            for (Dns resolver: resolvers) {
                if (resolver == null || resolver.name().length() > 80
                        || resolver.name().chars().anyMatch(c -> Character.isISOControl(c) || c == ';' || c == '='))
                    return "Cada resolutor DNS requiere un nombre válido de hasta 80 caracteres, sin ; ni =.";
                for (Ip ip: resolver.servers()) {
                    if (ip.scope() == Ip.Scope.UNSPECIFIED || ip.scope() == Ip.Scope.MULTICAST || ip.equals(Ip.BROADCAST))
                        return "El servidor DNS " + ip.text() + " de " + resolver.name() + " debe ser una dirección unicast.";
                    if (!ips.add(ip.identity())) return "El servidor DNS " + ip.text() + " está repetido en los resolutores de comprobación.";
                }
            }
            Set<String> types = new HashSet<>();
            for (String record: records)
                if (record == null || Type.value(record) <= 0 || !types.add(record.toUpperCase(Locale.ROOT)))
                    return "Los tipos de registro DNS deben ser válidos y no repetirse.";
            return "";
        }
    }

    /** Ajustes de doble pila IPv6. */
    @Spec(value = "ipv6", disableStatic = true)
    @Comment("Doble pila / IPv6")
    public static final class Ipv6 extends Holder {
        /** Anclas fijas que siempre participan en la comprobación de doble pila. */
        public static final List<String> ANCHORS = Endpoint.DUAL_STACK.stream().map(Endpoint::host).toList();

        // 13 ADICIONALES MAS LAS TRES ANCLAS: 16 DESTINOS EN TOTAL
        @Spec.Field
        @Comment({"Destinos adicionales", "Google, Cloudflare y Wikipedia siempre participan; 16 destinos en total"})
        @ListConditions(unique = true, limit = 13)
        public volatile List<String> hosts = List.of();

        // LOS NOMBRES DNS NO DISTINGUEN MAYUSCULAS: SE GUARDAN SIN ESPACIOS Y EN MINUSCULAS
        @Override
        void normalize() {
            if (hosts != null) hosts = hosts.stream().map(host -> host == null ? null : host.trim().toLowerCase(Locale.ROOT)).toList();
            super.normalize();
        }

        /** Anclas seguidas de los destinos adicionales. */
        public List<String> targets() {
            List<String> targets = new ArrayList<>(ANCHORS);
            targets.addAll(hosts);
            return List.copyOf(targets);
        }

        @Override
        String rules() {
            Set<String> seen = new HashSet<>(ANCHORS);
            for (String host: hosts) {
                if (!Endpoint.validName(host) || host.endsWith(".") || host.matches("[0-9.]+"))
                    return "Cada destino de doble pila debe ser un nombre DNS válido, sin IP, URL ni puerto.";
                if (!seen.add(host.toLowerCase(Locale.ROOT))) return "Los destinos de doble pila no pueden repetirse.";
            }
            return "";
        }
    }

    /** Ajustes de monitorización. */
    @Spec(value = "monitor", disableStatic = true)
    @Comment("Monitorización")
    public static final class Monitor extends Holder {
        @Spec.Field(suffix = "s")
        @Comment("Comprobación de puerta de enlace")
        @NumberConditions(minInt = 1, maxInt = 3600)
        public volatile int gatewaySec = 5;

        @Spec.Field(suffix = "s")
        @Comment("Comprobación de Internet IPv4 / IPv6")
        @NumberConditions(minInt = 1, maxInt = 3600)
        public volatile int dualStackSec = 5;

        @Spec.Field(suffix = "ms")
        @Comment("Contadores y conflictos LAN")
        @NumberConditions(minInt = 500, maxInt = 60_000)
        public volatile int lanMs = 1000;

        @Spec.Field(suffix = "s")
        @Comment("Estado de adaptadores")
        @NumberConditions(minInt = 1, maxInt = 3600)
        public volatile int adaptersSec = 5;

        @Spec.Field(suffix = "s")
        @Comment("Comprobación DNS")
        @NumberConditions(minInt = 1, maxInt = 3600)
        public volatile int dnsSec = 15;

        @Spec.Field(suffix = "s")
        @Comment("Seguridad DNS")
        @NumberConditions(minInt = 5, maxInt = 86_400)
        public volatile int dnsSecuritySec = 300;

        @Spec.Field(suffix = "s")
        @Comment("Dispositivos locales")
        @NumberConditions(minInt = 1, maxInt = 3600)
        public volatile int devicesSec = 5;

        @Spec.Field(suffix = "s")
        @Comment("Topología hacia el operador")
        @NumberConditions(minInt = 5, maxInt = 86_400)
        public volatile int upstreamSec = 120;

        @Spec.Field(suffix = "s")
        @Comment("Validación WAN")
        @NumberConditions(minInt = 1, maxInt = 3600)
        public volatile int wanSec = 60;

        @Spec.Field(suffix = "s")
        @Comment("IP pública y proveedor")
        @NumberConditions(minInt = 5, maxInt = 3600)
        public volatile int identitySec = 60;

        @Spec.Field(suffix = "s")
        @Comment("TLS, proxy y servicios")
        @NumberConditions(minInt = 5, maxInt = 3600)
        public volatile int interferenceSec = 60;

        @Spec.Field(suffix = "s")
        @Comment("Hardware, enlace y errores de NIC")
        @NumberConditions(minInt = 5, maxInt = 3600)
        public volatile int nicSec = 60;

        @Spec.Field(suffix = "s")
        @Comment("MTU de ruta")
        @NumberConditions(minInt = 5, maxInt = 3600)
        public volatile int pmtuSec = 60;

        @Spec.Field(suffix = "s")
        @Comment("Eventos de red de Windows")
        @NumberConditions(minInt = 10, maxInt = 3600)
        public volatile int eventsSec = 60;

        @Spec.Field(suffix = "s")
        @Comment("Salud TCP")
        @NumberConditions(minInt = 60, maxInt = 86_400)
        public volatile int tcpSec = 600;

        @Spec.Field(suffix = "s")
        @Comment("NAT y SIP ALG")
        @NumberConditions(minInt = 60, maxInt = 86_400)
        public volatile int natSec = 600;

        @Spec.Field(suffix = "s")
        @Comment("Router, UPnP y TR-064")
        @NumberConditions(minInt = 60, maxInt = 86_400)
        public volatile int routerSec = 600;
    }

    /** Tiempos de espera de las sondas. */
    @Spec(value = "timeouts", disableStatic = true)
    @Comment("Tiempos de espera de sondas")
    public static final class Timeouts extends Holder {
        @Spec.Field(suffix = "ms")
        @Comment("Consulta DNS")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int dnsMs = 2000;

        @Spec.Field(suffix = "ms")
        @Comment("Salto de traceroute")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int traceHopMs = 5000;

        @Spec.Field(suffix = "ms")
        @Comment("Sonda MTU de ruta")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int pmtuMs = 1200;

        @Spec.Field(suffix = "ms")
        @Comment("Conexión TCP IPv4 / IPv6")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int dualStackConnectMs = 1500;

        @Spec.Field(suffix = "ms")
        @Comment("Negociación TLS IPv4 / IPv6")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int dualStackTlsMs = 2000;

        @Spec.Field(suffix = "ms")
        @Comment("Ronda total IPv4 / IPv6")
        @NumberConditions(minInt = 500, maxInt = 180_000)
        public volatile int dualStackBudgetMs = 4500;

        @Spec.Field(suffix = "ms")
        @Comment("Fase DNS / STUN de la validación WAN")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int stunMs = 1500;

        @Spec.Field(suffix = "ms")
        @Comment("Conexión de inspección TLS")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int tlsConnectMs = 4000;

        @Spec.Field(suffix = "ms")
        @Comment("Negociación de inspección TLS")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int tlsHandshakeMs = 4000;

        @Spec.Field(suffix = "ms")
        @Comment("Ronda total de inspección TLS")
        @NumberConditions(minInt = 500, maxInt = 180_000)
        public volatile int tlsBudgetMs = 15_000;

        @Spec.Field(suffix = "ms")
        @Comment("Identidad pública / RDAP / proxy HTTP")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int httpMs = 4000;

        @Spec.Field(suffix = "ms")
        @Comment("Identidad pública / ASN por DNS")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int identityDnsMs = 2000;

        @Spec.Field(suffix = "ms")
        @Comment("Comportamiento NAT (STUN)")
        @NumberConditions(minInt = 100, maxInt = 30_000)
        public volatile int natMs = 1500;

        @Spec.Field(suffix = "ms")
        @Comment("Prueba SIP ALG")
        @NumberConditions(minInt = 100, maxInt = 30_000)
        public volatile int sipMs = 2500;
    }

    /** Ajustes de la red local. */
    @Spec(value = "lan", disableStatic = true)
    @Comment("Red local")
    public static final class Lan extends Holder {
        @Spec.Field(suffix = "ms")
        @Comment("Trazas de rutas WAN observadas")
        @NumberConditions(minInt = 1000, maxInt = 60_000)
        public volatile int wanTraceBudgetMs = 12_000;

        @Spec.Field(suffix = "ms")
        @Comment("Sonda ICMP de dispositivo")
        @NumberConditions(minInt = 100, maxInt = 5000)
        public volatile int icmpMs = 320;

        @Spec.Field(suffix = "ms")
        @Comment("Sonda TCP de dispositivo")
        @NumberConditions(minInt = 100, maxInt = 5000)
        public volatile int tcpMs = 300;

        @Spec.Field(suffix = "ms")
        @Comment("Descubrimiento de móviles por mDNS (ADB, Quick Share, Apple)")
        @NumberConditions(minInt = 100, maxInt = 2000)
        public volatile int mobileMs = 1200;

        @Spec.Field(suffix = "ms")
        @Comment("Identidad HTTP del router")
        @NumberConditions(minInt = 100, maxInt = 10_000)
        public volatile int routerHttpMs = 900;

        @Spec.Field(suffix = "ms")
        @Comment("Nombre local NBNS / mDNS")
        @NumberConditions(minInt = 100, maxInt = 5000)
        public volatile int nameMs = 400;

        @Spec.Field(suffix = "ms")
        @Comment("Identidad IPP / SNMP y portales")
        @NumberConditions(minInt = 200, maxInt = 10_000)
        public volatile int serviceMs = 2000;

        @Spec.Field(suffix = "s")
        @Comment("Ronda de identificación de dispositivos")
        @NumberConditions(minInt = 1, maxInt = 300)
        public volatile int enrichBudgetSec = 45;

        @Spec.Field(suffix = "ms")
        @Comment("Conexión de escaneo de puertos")
        @NumberConditions(minInt = 100, maxInt = 2000)
        public volatile int portMs = 500;

        @Spec.Field(suffix = "s")
        @Comment("Ventana de observación de conflictos")
        @NumberConditions(minInt = 5, maxInt = 3600)
        public volatile int conflictRetentionSec = 60;

        @Spec.Field(suffix = "ms")
        @Comment("Muestra de errores de NIC")
        @NumberConditions(minInt = 500, maxInt = 60_000)
        public volatile int nicSampleMs = 1000;

        @Spec.Field(suffix = "ms")
        @Comment("UPnP y TR-064 del router")
        @NumberConditions(minInt = 100, maxInt = 30_000)
        public volatile int upnpMs = 2500;
    }

    /** Tiempos de las sondas de ancho de banda. */
    @Spec(value = "bandwidthTiming", disableStatic = true)
    @Comment("Tiempos de ancho de banda")
    public static final class BandwidthTiming extends Holder {
        @Spec.Field(suffix = "ms")
        @Comment("Intervalo de sonda de bufferbloat")
        @NumberConditions(minInt = 100, maxInt = 5000)
        public volatile int bloatIntervalMs = 200;

        @Spec.Field(suffix = "ms")
        @Comment("Espera de la sonda de latencia")
        @NumberConditions(minInt = 100, maxInt = 5000)
        public volatile int bloatTimeoutMs = 1000;

        @Spec.Field(suffix = "ms")
        @Comment("Referencia de bufferbloat")
        @NumberConditions(minInt = 1000, maxInt = 60_000)
        public volatile int bloatBaselineMs = 3000;

        @Spec.Field(suffix = "ms")
        @Comment("Conexión de ancho de banda")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int connectMs = 6000;

        @Spec.Field(suffix = "ms")
        @Comment("Lectura de control de iPerf")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int controlMs = 8000;

        @Spec.Field(suffix = "ms")
        @Comment("Lectura de datos de iPerf")
        @NumberConditions(minInt = 100, maxInt = 60_000)
        public volatile int dataMs = 5000;
    }

    /** Ajustes del diagnóstico profundo. */
    @Spec(value = "deep", disableStatic = true)
    @Comment("Diagnóstico profundo")
    public static final class Deep extends Holder {
        /** Límites de las capturas ETW y de la auditoría DHCP; el helper elevado los aplica sin cargar el archivo. */
        public static final int ETW_MIN = 500, ETW_MAX = 30_000, DHCP_WINDOW_MIN = 1000, DHCP_WINDOW_MAX = 30_000,
                DHCP_RETRY_MIN = 200, DHCP_RETRY_MAX = 5000;

        @Spec.Field(suffix = "s")
        @Comment("Intervalo entre diagnósticos")
        @NumberConditions(minInt = 30, maxInt = 3600)
        public volatile int intervalSec = 300;

        @Spec.Field(suffix = "ms")
        @Comment("Muestra de contadores ETW")
        @NumberConditions(minInt = ETW_MIN, maxInt = ETW_MAX)
        public volatile int etwSampleMs = 2500;

        @Spec.Field(suffix = "ms")
        @Comment("Captura de eventos ETW")
        @NumberConditions(minInt = ETW_MIN, maxInt = ETW_MAX)
        public volatile int etwEventsMs = 3000;

        @Spec.Field(suffix = "ms")
        @Comment("Ventana de observación DHCP")
        @NumberConditions(minInt = DHCP_WINDOW_MIN, maxInt = DHCP_WINDOW_MAX)
        public volatile int dhcpWindowMs = 4000;

        @Spec.Field(suffix = "ms")
        @Comment("Espera entre reintentos DHCP")
        @NumberConditions(minInt = DHCP_RETRY_MIN, maxInt = DHCP_RETRY_MAX)
        public volatile int dhcpRetryMs = 800;

        @Override
        String rules() {
            return dhcpRetryMs < dhcpWindowMs ? "" : "El reintento DHCP debe ser menor que la ventana de observación.";
        }
    }

    /** Borrador completo: una copia independiente de cada grupo que solo se publica al aplicarlo. */
    public record Draft(Background background, Ping ping, Trace trace, Vpn vpn, Bandwidth bandwidth, Wifi wifi, Lookup dns, Ipv6 ipv6,
                        Monitor monitor, Timeouts timeouts, Lan lan, BandwidthTiming bandwidthTiming, Deep deep) {
        /** Copia de los valores vivos. */
        public static Draft current() {
            synchronized (LOCK) {
                return new Draft(BACKGROUND, PING, TRACE, VPN, BANDWIDTH, WIFI, DNS, IPV6, MONITOR, TIMEOUTS, LAN, BANDWIDTH_TIMING, DEEP)
                        .copy();
            }
        }

        /** Copia independiente de este borrador. */
        public Draft copy() {
            return new Draft(background.copy(), ping.copy(), trace.copy(), vpn.copy(), bandwidth.copy(), wifi.copy(), dns.copy(),
                    ipv6.copy(), monitor.copy(), timeouts.copy(), lan.copy(), bandwidthTiming.copy(), deep.copy());
        }

        /** Grupo de este borrador que corresponde al grupo declarado. */
        public Holder holder(Group group) {
            for (Holder holder: List.of(background, ping, trace, vpn, bandwidth, wifi, dns, ipv6, monitor, timeouts, lan, bandwidthTiming,
                    deep))
                if (holder.getClass() == group.live().getClass()) return holder;
            throw new IllegalArgumentException("Undeclared settings group: " + group.name());
        }

        /** Primer problema de validación de cualquier grupo, o cadena vacía si el borrador es válido. */
        public String error() {
            for (Group group: GROUPS) {
                String error = holder(group).error();
                if (!error.isEmpty()) return error;
            }
            return "";
        }

        /**
         * Valida y copia el borrador sobre los valores vivos. Con {@code persist} marca cada campo cambiado para que
         * waterconfig lo guarde en segundo plano; sin él, el cambio solo dura esta sesión.
         *
         * @throws IllegalArgumentException con el motivo en español si el borrador no es válido
         * @throws IllegalStateException si se pide guardar y settings.toml no está cargado en esta sesión
         */
        public void apply(boolean persist) {
            for (Group group: GROUPS) holder(group).normalize();
            String error = error();
            if (!error.isEmpty()) throw new IllegalArgumentException(error);
            ConfigSpec spec = persist ? WaterConfig.spec(NAME, false) : null;
            if (persist && spec == null)
                throw new IllegalStateException("No se pudo guardar la configuración: settings.toml no está cargado en esta sesión.");
            List<String> changed = new ArrayList<>();
            synchronized (LOCK) {
                for (Group group: GROUPS) {
                    Holder source = holder(group);
                    for (Entry entry: group.entries()) {
                        Object value = entry.value(source);
                        if (Objects.equals(value, entry.value(group.live()))) continue;
                        entry.value(group.live(), value);
                        changed.add(entry.id());
                    }
                }
            }
            // SE MARCA AL TERMINAR: EL WORKER NO GUARDA POR ESTE CAMBIO UN ESTADO A MEDIO APLICAR
            if (spec != null) for (String id: changed) spec.markDirty(spec.findField(id));
        }
    }
}
