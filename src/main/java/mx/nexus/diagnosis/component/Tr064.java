package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Finding;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.Tr064Result;
import mx.nexus.diagnosis.data.Tr064Result.Access;
import mx.nexus.diagnosis.data.Tr064Result.Action;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * TR-064 del router (configuración desde la LAN, típica de FRITZ!Box): lee su descripción en el puerto 49000 o por
 * SSDP y prueba unas pocas acciones de consulta sin enviar credenciales. Nunca llama acciones de escritura.
 */
public final class Tr064 {
    private static final Marker IT = MarkerManager.getMarker(Tr064.class.getSimpleName());
    // PUERTOS Y RUTA DE AVM, EL TIPO SSDP DEL FORO DSL CUBRE A OTROS FABRICANTES
    private static final int PORT = 49_000, HTTPS_PORT = 49_443, TEXT_LIMIT = 256;
    private static final String DESCRIPTION_PATH = "/tr64desc.xml", ST = "urn:dslforum-org:device:InternetGatewayDevice:1";
    private static final String SERVICE_PREFIX = "urn:dslforum-org:service:";
    // UPnP ERROR 606: ACCION NO AUTORIZADA, 401: ACCION INEXISTENTE
    private static final int NOT_AUTHORIZED = 606, INVALID_ACTION = 401;
    // SOLO CONSULTAS: IDENTIDAD, CANTIDAD DE EQUIPOS, WI-FI E IP WAN. NUNCA Set*, Add*, Delete*, Reboot NI GetSecurityKeys
    private static final List<String[]> READS = List.of(new String[]{"DeviceInfo:1", "GetInfo"},
            new String[]{"Hosts:1", "GetHostNumberOfEntries"}, new String[]{"WLANConfiguration:1", "GetInfo"},
            new String[]{"WANIPConnection:1", "GetExternalIPAddress"}, new String[]{"WANPPPConnection:1", "GetExternalIPAddress"});

    private Tr064() {}

    /**
     * Busca TR-064 en {@code gateway} desde {@code source} (IPv4 de la interfaz de pruebas) y prueba sus acciones de
     * consulta sin credenciales. Del puerto HTTPS 49443 solo informa si acepta conexiones. Bloquea.
     */
    public static Tr064Result inspect(Ip source, Ip gateway, int timeoutMs) {
        return inspect(source, gateway, PORT, HTTPS_PORT, new InetSocketAddress(Endpoint.SSDP_V4.ip().inet(), Endpoint.SSDP_V4.port()),
                timeoutMs);
    }

    // PUERTOS Y GRUPO SSDP INYECTABLES PARA LAS PRUEBAS CON SERVIDORES LOCALES
    static Tr064Result inspect(Ip source, Ip gateway, int port, int httpsPort, InetSocketAddress group, int timeoutMs) {
        if (timeoutMs < 100 || timeoutMs > 30_000) throw new IllegalArgumentException("TR-064 timeout must be 100..30000 ms");
        if (source == null || gateway == null || source.v6() || gateway.v6())
            return absent(gateway, false, "La interfaz no tiene una puerta de enlace IPv4.");
        final Future<Boolean> https = Threads.fanout().submit(() ->
                !Topology.openPorts(source.inet(), gateway.inet(), new int[]{httpsPort}, timeoutMs, false).isEmpty());
        Ssdp.Description description = null;
        int descriptionPort = 0;
        try {
            description = Ssdp.describe(source, gateway, "http://" + gateway.text() + ':' + port + DESCRIPTION_PATH, timeoutMs);
            descriptionPort = port;
        } catch (IOException unavailable) {
            // SIN EL PUERTO DE AVM, OTROS FABRICANTES SE ANUNCIAN POR SSDP CON EL TIPO DEL FORO DSL. SOLO VALE LA PUERTA DE
            // ENLACE Y Ssdp.describe EXIGE QUE SU LOCATION APUNTE A ELLA MISMA
            try {
                for (final Ssdp.Reply reply: Ssdp.search(source, group, ST, timeoutMs)) {
                    if (!reply.from().same(gateway) || reply.location().isEmpty()) continue;
                    description = Ssdp.describe(source, gateway, reply.location(), timeoutMs);
                    final URI location = URI.create(reply.location());
                    descriptionPort = location.getPort() > 0 ? location.getPort() : 80;
                    break;
                }
            } catch (IOException | IllegalArgumentException silent) {
                LOGGER.debug(IT, "TR-064 discovery found nothing on {}", gateway, silent);
            }
        }
        boolean tls = false;
        try {
            tls = https.get(timeoutMs + 500L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException | TimeoutException failed) {
            https.cancel(true);
        }
        if (description != null && !(description.deviceType().contains("dslforum-org") || !description.services("dslforum-org").isEmpty()))
            description = null;
        if (description == null) return tls ? absent(gateway, true, "El puerto 49443 acepta conexiones: TR-064 por HTTPS probable. "
                + "No se leyó su descripción porque usa un certificado propio del router.") : absent(gateway, false, "No disponible.");
        final List<Action> actions = new ArrayList<>();
        String manufacturer = description.manufacturer(), model = description.modelName(), software = "", hardware = "";
        // LAS CONSULTAS COMPARTEN UN PLAZO TOTAL: UN ROUTER QUE RESPONDE LENTO A PROPOSITO NO ALARGA LA RONDA
        final long deadline = System.nanoTime() + (long) READS.size() * timeoutMs * 1_000_000L;
        for (final String[] read: READS) {
            final List<Ssdp.Service> services = description.services(SERVICE_PREFIX + read[0]);
            if (services.isEmpty()) continue;
            final Ssdp.Service service = services.getFirst();
            final Upnp.Soap reply = Upnp.call(source, service, read[1], Map.of(), timeoutMs, deadline);
            final Map<String, String> values = reply.values();
            if (reply.ok()) {
                final String detail = switch (read[0]) {
                    case "DeviceInfo:1" -> {
                        manufacturer = values.getOrDefault("NewManufacturerName", manufacturer);
                        model = values.getOrDefault("NewModelName", model);
                        software = values.getOrDefault("NewSoftwareVersion", "");
                        hardware = values.getOrDefault("NewHardwareVersion", "");
                        yield "Expone fabricante, modelo, número de serie, firmware y el registro del router";
                    }
                    case "Hosts:1" -> "Expone la lista de " + Text.clean(values.getOrDefault("NewHostNumberOfEntries", "?"), 8) + " equipos de la red";
                    case "WLANConfiguration:1" -> "Expone la configuración Wi-Fi (red " + Text.clean(values.getOrDefault("NewSSID", "?"), 64) + ")";
                    default -> "Expone la IP WAN " + Text.clean(values.getOrDefault("NewExternalIPAddress", "?"), 64);
                };
                actions.add(new Action(service.serviceType(), read[1], Access.OPEN, detail));
            } else if (reply.status() == 401 || reply.error() == NOT_AUTHORIZED) {
                actions.add(new Action(service.serviceType(), read[1], Access.PROTECTED,
                        reply.authenticate().toLowerCase(Locale.ROOT).startsWith("digest") ? "Pide usuario y contraseña (Digest)" : "Pide autorización"));
            } else if (reply.error() == INVALID_ACTION) {
                actions.add(new Action(service.serviceType(), read[1], Access.UNSUPPORTED, "El router no implementa esta acción"));
            } else {
                actions.add(new Action(service.serviceType(), read[1], Access.ERROR, reply.status() == 0 ? "Sin respuesta"
                        : "HTTP " + reply.status() + (reply.error() > 0 ? ", UPnPError " + reply.error() : "")));
            }
        }
        final Set<String> services = new LinkedHashSet<>();
        for (final Ssdp.Service service: description.services("")) services.add(service.serviceType());
        return assess(gateway, descriptionPort, tls, Text.clean(manufacturer, TEXT_LIMIT), Text.clean(model, TEXT_LIMIT),
                description.modelNumber(), Text.clean(software, TEXT_LIMIT), Text.clean(hardware, TEXT_LIMIT), List.copyOf(services), actions);
    }

    // VEREDICTO: DATOS SIN CONTRASEÑA = AMBAR, ACCIONES PROTEGIDAS = BUENO, NINGUNA CONSULTA CONCLUYENTE = NEUTRAL
    static Tr064Result assess(Ip host, int port, boolean https, String manufacturer, String model, String modelNumber,
                              String software, String hardware, List<String> services, List<Action> actions) {
        final List<String> exposed = actions.stream().filter(action -> action.access() == Access.OPEN).map(Action::detail).toList();
        final boolean protectedAny = actions.stream().anyMatch(action -> action.access() == Access.PROTECTED);
        final List<Finding> findings = new ArrayList<>();
        if (!exposed.isEmpty()) findings.add(new Finding(State.AMBER, "TR-064 entrega datos sin contraseña", String.join(". ", exposed)
                + ". Cualquier programa de tu red puede leerlos. Exige usuario y contraseña para TR-064 o desactiva el acceso de "
                + "aplicaciones en el router."));
        final State state = !exposed.isEmpty() ? State.AMBER : protectedAny ? State.GOOD : State.NEUTRAL;
        final String name = Ssdp.label(manufacturer, model);
        final String summary = "TR-064 activo" + (name.isEmpty() ? "" : " en " + name) + " (puerto " + port + (https ? ", HTTPS 49443" : "")
                + "). " + (!exposed.isEmpty() ? "Entrega datos sin contraseña." : protectedAny ? "Sus consultas piden contraseña."
                : "No se pudo comprobar si pide contraseña.");
        return new Tr064Result(true, host, port, https, manufacturer, model, modelNumber, software, hardware, services, actions,
                findings, state, summary, System.currentTimeMillis());
    }

    private static Tr064Result absent(Ip host, boolean https, String summary) {
        return new Tr064Result(https, host, 0, https, "", "", "", "", "", List.of(), List.of(), List.of(), State.NEUTRAL, summary, System.currentTimeMillis());
    }
}
