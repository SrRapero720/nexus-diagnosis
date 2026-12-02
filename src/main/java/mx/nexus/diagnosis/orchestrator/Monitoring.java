package mx.nexus.diagnosis.orchestrator;

import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.component.BackgroundHistory;
import mx.nexus.diagnosis.component.ConnectionEvents;
import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.component.DnsCheck;
import mx.nexus.diagnosis.component.DnsGuard;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.HotVisor;
import mx.nexus.diagnosis.component.IdentityProbe;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.component.LanMonitor;
import mx.nexus.diagnosis.component.LinkLayer;
import mx.nexus.diagnosis.component.NatBehavior;
import mx.nexus.diagnosis.component.NetworkMap;
import mx.nexus.diagnosis.component.PingProbe;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.PortScanner;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.RouterFingerprint;
import mx.nexus.diagnosis.component.SipAlg;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.component.TcpHealth;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.component.Topology;
import mx.nexus.diagnosis.component.Tr064;
import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.component.Upnp;
import mx.nexus.diagnosis.component.WindowsEvents;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Family;
import mx.nexus.diagnosis.config.NexusConfig.Ping;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.BandwidthResult;
import mx.nexus.diagnosis.data.BufferbloatResult;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.DnsAggregate;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.FingerprintResult;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.LinkReport;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.PingStats;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.SipAlgResult;
import mx.nexus.diagnosis.data.TcpReport;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.Tr064Result;
import mx.nexus.diagnosis.data.UpnpResult;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.data.WifiLink;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.LinkNegotiation;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Tcpip4199;
import mx.nexus.diagnosis.nativebridge.Wifi;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Action;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Exclusive;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Impact;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Run;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Task;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.time.Year;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.stream.Collectors;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.NexusDiagnosis.SMOKE;
import static mx.nexus.diagnosis.config.NexusConfig.BACKGROUND;
import static mx.nexus.diagnosis.config.NexusConfig.DEEP;
import static mx.nexus.diagnosis.config.NexusConfig.DNS;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.config.NexusConfig.MONITOR;
import static mx.nexus.diagnosis.config.NexusConfig.PING;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;
import static mx.nexus.diagnosis.config.NexusConfig.TRACE;
import static mx.nexus.diagnosis.config.NexusConfig.WIFI;

/**
 * Diagnóstico continuo de la red: registra en el orquestador una tarea por componente, retiene sus resultados para el
 * reporte, alimenta el registro de eventos y entrega cada resultado vigente a la vista en su hilo.
 */
public final class Monitoring implements AutoCloseable {
    private static final Marker IT = MarkerManager.getMarker(Monitoring.class.getSimpleName());
    // LO QUE GENERA TRAFICO O LEE LA RED SE SUSPENDE DURANTE EL ANCHO DE BANDA
    private static final Exclusive[] PAUSED = Exclusive.values();
    // ENRIQUECIMIENTO: SEIS EQUIPOS A LA VEZ, CADA UNO CON SU PTR, NBNS Y SERVICIOS EN PARALELO EN EL ABANICO
    private static final int ENRICH_PERMITS = 6;
    // HOT VISOR: SALTOS SONDEADOS A LA VEZ EN CADA RONDA
    private static final int HOP_PERMITS = 12;
    // EL REGISTRO DE EVENTOS SOLO AÑADE CONFLICTOS 4199: NO NECESITA EL SEGUNDO A SEGUNDO DEL MONITOR DE LA LAN
    private static final long SYSTEM_EVENTS_MS = 5_000;
    // AL PASAR AL ESCANER LA PRIMERA TRAZA PERIODICA ESPERA MEDIO MINUTO: LA ULTIMA DEL MODO COMPLETO SIGUE FRESCA
    private static final long SCAN_DELAY_MS = 30_000;
    // INCIDENTES NUEVOS DEL REGISTRO DE WINDOWS QUE UN SONDEO ANOTA COMO MAXIMO: UNA RAFAGA NO INUNDA EL HISTORIAL
    private static final int FRESH_NOTES = 20;
    // VELOCIDAD Y DUPLEX DE WMI: SE RELEEN AL CAMBIAR LOS ENLACES Y, AUN SIN CAMBIOS, CADA 10 MINUTOS
    private static final long LINK_REFRESH_MS = 600_000;

    /** Perfil de tareas: diagnóstico completo, escáner mínimo en segundo plano o inactivo (solo MCP). */
    public enum Mode {
        FULL, SCANNER, IDLE
    }

    /** Destino de los resultados; cada método corre en el hilo de la vista y solo con resultados vigentes. */
    public interface View {
        /** Ejecuta la acción en el hilo de la vista. */
        void post(Runnable action);

        /** Indica si el llamador ya está en el hilo de la vista. */
        boolean onViewThread();

        /** Muestra la instantánea de la red local. */
        void network(Computer snapshot);
        /** Muestra las estadísticas de ping. */
        void ping(PingStats stats);
        /** Destino visible del ping; {@code override} indica una IP temporal de dispositivo en lugar de la configurada. */
        void pingTarget(String text, boolean override);
        /** Indica si el ping está en pausa. */
        void pingPaused(boolean paused);
        /** Muestra la evaluación de doble pila y los resultados de Happy Eyeballs. */
        void dualStack(DualStack.Assessment assessment, Eyeballs.Report eyeballs, long at);
        /** Muestra las anomalías de la LAN. */
        void lan(LanAnomalies lan);
        /** Muestra las rutas de MTU de trayecto y la medición. */
        void pathMtu(Iphlp.PathSnapshot paths, Pmtu.PathMtu measured, int mtuV4);
        /** Muestra el estado Wi-Fi. */
        void wifi(WifiState wifi, long at);
        /** Muestra los adaptadores, sus estadísticas y los túneles. */
        void routes(Adapter.Snapshot adapters, List<Iphlp.IfStats> stats, List<Ras.Connection> tunnels, long at);
        /** Muestra la identidad pública y los GUID de la conexión. */
        void identity(PublicIdentity identity, String guid, String guidV6);
        /** Muestra los proveedores por IP. */
        void providers(Map<Ip, Asn> providers);
        /** Muestra la salud de la tarjeta de red principal y los dispositivos de red. */
        void nic(SystemInfo.NicHealth primary, List<NicHardware.NicDevice> devices, int year, long at);
        /** Muestra el resultado de interferencia, indicando si el enlace es Wi-Fi. */
        void interference(Interference result, boolean wifi);
        /** Muestra el resultado del diagnóstico profundo. */
        void deep(DeepDiagnosis.DeepResult result);
        /** Muestra el avance del diagnóstico profundo. */
        void deepProgress(String text);
        /** Muestra el criterio de CGNAT detectado. */
        void cgnat(TopologyUpstream.CgnatCriterion criterion);
        /** Muestra la etiqueta del ASN de salida. */
        void egressAsn(String label);
        /** Latencia de un resolver; {@code measured} nulo indica que no hay tipos de registro que consultar. */
        void resolver(Ip ip, DnsAggregate measured);
        /** Muestra la salud DNS de los resolvers. */
        void dnsHealth(List<DnsHealth> health);
        /** Muestra las filas del Hot Visor. */
        void hotVisor(List<HotVisor.Row> rows);
        /** Hot Visor seleccionado pero en espera: de una traza completa o del fin del ancho de banda. */
        void hotVisorPaused(boolean bandwidth);
        /** Traza en curso o terminada ({@code complete}); los tramos llegan crudos y la vista los une en un trayecto. */
        void trace(List<Traceroute.Leg> legs, boolean v4Mapped, String status, boolean complete);
        /** Marca si hay una traza en curso. */
        void traceBusy(boolean busy);
        /** Salud TCP de las conexiones activas. Un null borra el resultado anterior. */
        void tcp(TcpReport report);
        /** Eventos de red del registro de Windows. Un null borra el resultado anterior. */
        void windowsEvents(EventReport report);
        /** Velocidad, dúplex y errores de los puertos físicos. Un null borra el resultado anterior. */
        void link(LinkReport report);
        /** Comportamiento NAT y SIP ALG de la interfaz de pruebas. Un null borra el resultado anterior. */
        void nat(NatResult nat, SipAlgResult sipAlg);
        /** UPnP IGD, TR-064 y huella del router de la interfaz de pruebas. Un null borra el resultado anterior. */
        void router(UpnpResult upnp, Tr064Result tr064, FingerprintResult router);
    }

    /** Medición de la traza; las pruebas la sustituyen por un transporte determinista. */
    @FunctionalInterface
    public interface Trace {
        /** Mide la traza hacia el destino configurado y reporta los tramos parciales por {@code progress}. */
        List<Traceroute.Leg> measure(NexusConfig.Trace config, boolean ipv6, Consumer<List<Traceroute.Leg>> progress)
                throws IOException, InterruptedException;
    }

    // LA EPOCA DISTINGUE UNA NUEVA CONEXION AUNQUE WINDOWS RECUPERE LAS MISMAS DIRECCIONES A→B→A.
    record TopologySource(String key, long generation) {
        TopologySource next(String source) {
            return key.equals(source) ? this : new TopologySource(source, generation + 1);
        }
    }

    // ULTIMA LECTURA WMI DE LOS ENLACES CON LA FIRMA DE LOS CONTADORES QUE LA PRODUJO
    private record LinkCache(String key, long at, List<LinkNegotiation.Link> links) {}

    private final Orchestrator orchestrator = new Orchestrator();
    private final NetworkDiagnosis diagnosis = new NetworkDiagnosis();
    private final ConnectionEvents events = new ConnectionEvents();
    private final ExecutorService enrichment = Threads.fanout(ENRICH_PERMITS);
    private final ExecutorService hops = Threads.fanout(HOP_PERMITS);
    // TRAZA: UN HILO PROPIO (EXPIRA OCIOSO). LA TRAZA DE ARRANQUE NO ESPERA DETRAS DE BARRIDOS NI DE RONDAS PESADAS Y SOLO
    // HAY UNA EN VUELO: CADA INVALIDACION INTERRUMPE LA ANTERIOR ANTES DE QUE CORRA LA NUEVA
    private final ExecutorService tracer = Threads.pool("nexus-trace", 1);
    private final View view;
    private final Trace trace;
    // LIGERAS: LECTURAS NATIVAS DE POCOS MS SOBRE LA FOTO COMPARTIDA DE ADAPTADORES Y CONTADORES DE 250 ms. PESADAS: ESPERAN
    // RED O TIMEOUT (ECO, DNS, TLS, BARRIDOS, ETW) O INVENTARIOS LENTOS (SETUPAPI, EVENTOS), CON UNA SOLA RONDA EN VUELO
    private final Task adapters, lan, systemEvents, wifi, hardware, ping, hot, gateway, eye, identity, wan, discovery, pmtu,
            interference, upstream, dnsGuard, deep, scan, windowsLog, tcp, nat, router;
    private final Map<Ip, Task> resolvers = new ConcurrentHashMap<>();
    private final Object topologyLock = new Object();
    private final Tcpip4199 tcpip4199 = new Tcpip4199();
    // UN SOLO LECTOR DEL REGISTRO DE WINDOWS: SU PRIMER SONDEO LEE 24 h Y LOS SIGUIENTES SOLO LO NUEVO DESDE SU MARCA
    private final WindowsEvents windowsReader = new WindowsEvents();
    private final BackgroundHistory history;

    private volatile Mode mode = Mode.FULL;
    // DESDE CUANDO LA VISTA NO RECIBE RESULTADOS (FUERA DEL MODO COMPLETO), 0 EN EL MODO COMPLETO
    private volatile long frozenAt;
    private volatile Ping pingConfig = PING.copy();
    private String pingOverride;
    private int pingInterface = -1;
    private String pingGuid = "";
    private volatile boolean started, deepStarted, closed;
    // TRAZA: SOLO EL HILO DE LA VISTA CAMBIA tracing, Y CADA INVALIDACION SUBE LA GENERACION E INTERRUMPE AL TRAZADOR.
    // traceWorker SE FIJA Y SE LIMPIA BAJO traceLock: UNA INTERRUPCION NUNCA ALCANZA AL SIGUIENTE TRABAJO DEL HILO
    private volatile long traceGeneration;
    private volatile boolean tracePending, tracing;
    private final Object traceLock = new Object();
    private Thread traceWorker;
    // HOT VISOR: MODO ELEGIDO, ULTIMA TRAZA COMPLETA Y TRAZA SERVIDA (SOLO HILO DE LA VISTA)
    private volatile boolean hotMode, hotActive;
    private List<Traceroute.Leg> hotLegs = List.of(), hotServed;
    private long renderedRevision;
    private Set<String> upstreamScopes = Set.of();
    private volatile String observedPath = "";
    private volatile TopologySource topologySource = new TopologySource("", 0);
    private volatile boolean upstreamMeasured;
    // HECHOS PARA EL RESCAN Y LA DETECCION CGNAT (c): IP LOCAL, GATEWAY, IDENTIDAD PUBLICA Y ULTIMA CADENA ASCENDENTE
    private volatile Ip factsLocalV4, factsGatewayV4;
    private volatile String factsHost;
    private volatile PublicIdentity lastIdentity;
    private volatile TopologyUpstream lastUpstream;
    private volatile Eyeballs.Report lastEyeballs;
    private volatile DualStack.Assessment lastDualStack;
    private volatile SystemInfo.Hardware lastHardware;
    private volatile WifiState lastWifi;
    private volatile Pmtu.PathMtu lastPmtu;
    private String lastPmtuLogKey = "";
    private volatile Adapter.Snapshot lastAdapters;
    // MONITOR RODANTE DE LA LAN: CINCO INTERVALOS POR NIC + DAD/ARP; DHCP SE ACTUALIZA DESDE EL DIAGNOSTICO PROFUNDO
    private volatile LanMonitor lanMonitor = new LanMonitor();
    private volatile LanAnomalies lastLan;
    private volatile List<LanMonitor.GatewayCheck> lastGatewayChecks = List.of();
    private volatile Interference lastInterference;
    private volatile DeepDiagnosis.DeepResult lastDeepDiagnosis;
    private final Map<Ip, DnsHealth> health = new ConcurrentHashMap<>();
    private final Map<Ip, DnsAggregate> lastDnsAggregates = new ConcurrentHashMap<>();
    private final Map<Ip, Long> lastDnsAt = new ConcurrentHashMap<>();
    private volatile PingStats lastPing;
    private volatile List<Hop> lastTrace;
    private volatile List<Traceroute.Leg> lastTraceLegs = List.of();
    private volatile long lastPingAt, lastTraceAt, lastIdentityAt, lastDeepDiagnosisAt, lastEyeAt, lastPmtuAt,
            lastHardwareAt, lastAdaptersAt, lastInterferenceAt;
    // EQUIPO Y ENLACE (TODO EL SISTEMA, SOBREVIVEN A LA SELECCION) Y ROUTER Y NAT (DE LA INTERFAZ DE PRUEBAS)
    private volatile TcpReport lastTcp;
    private volatile EventReport lastEvents;
    private volatile LinkReport lastLink;
    private volatile NatResult lastNat;
    private volatile SipAlgResult lastSipAlg;
    private volatile UpnpResult lastUpnp;
    private volatile Tr064Result lastTr064;
    private volatile FingerprintResult lastRouter;
    private volatile long lastNatAt, lastRouterAt;
    private volatile LinkCache linkCache;

    /** Crea el monitoreo con la vista, la traza y el historial dados y registra sus tareas. */
    public Monitoring(View view, Trace trace, BackgroundHistory history) {
        this.view = view;
        this.trace = trace;
        this.history = history;
        events.configure(false);
        Orchestrator.select("");
        // LAS TAREAS SE REGISTRAN SIN ACCION: restartProbes LAS ARMA SEGUN EL MODO Y UNA DETENIDA IGNORA LAS PETICIONES.
        // EL ESCALON ESPACIA EL PRIMER TURNO DE CADA TAREA PESADA PARA QUE EL ARRANQUE NO DISPARE TODAS LAS SONDAS A LA VEZ
        adapters = orchestrator.task("adapters", Impact.LIGHT, 0, () -> MONITOR.adaptersSec * 1000L, null, PAUSED);
        lan = orchestrator.task("LAN", Impact.LIGHT, 100, () -> MONITOR.lanMs, null, PAUSED);
        // EL REGISTRO DE EVENTOS SE LEE DEL MAS NUEVO HACIA ATRAS HASTA LA LECTURA ANTERIOR; AUN ASI ES E/S DEL SISTEMA
        systemEvents = orchestrator.task("system events", Impact.HEAVY, 200, () -> SYSTEM_EVENTS_MS, null, PAUSED);
        // EL WI-FI SOLO LEE LA LISTA QUE YA TIENE EL SERVICIO WLAN (NO ESCANEA) Y SIGUE VIVO DURANTE EL ANCHO DE BANDA. ES
        // PESADA: ~1 ms EN REGIMEN, PERO ABRIR EL SERVICIO TARDA ~0.8 s Y UNA CONSULTA PUEDE ESPERAR A UN ESCANEO EN CURSO
        wifi = orchestrator.task("Wi-Fi", Impact.HEAVY, 150, () -> WIFI.refreshSec * 1000L, null);
        // EL INVENTARIO SETUPAPI TARDA DECENAS DE ms: VA AL POOL PESADO; LA SEGUNDA LECTURA DE CONTADORES (3 ms) LA
        // PROGRAMA UN TEMPORIZADOR LIGERO, ASI NINGUN HILO DUERME ENTRE AMBAS
        hardware = orchestrator.task("NIC hardware", Impact.HEAVY, 4000, () -> MONITOR.nicSec * 1000L, null, PAUSED);
        ping = orchestrator.task("ping", Impact.HEAVY, 0, () -> pingConfig.intervalMs, null, PAUSED);
        hot = orchestrator.task("hot visor", Impact.HEAVY, 0, () -> HotVisor.INTERVAL_MS, null, PAUSED);
        // ResolveIpNetEntry2 ESPERA HASTA ~3 s A UNA PUERTA DE ENLACE QUE NO RESPONDE
        gateway = orchestrator.task("gateway", Impact.HEAVY, 400, () -> MONITOR.gatewaySec * 1000L, null, PAUSED);
        eye = orchestrator.task("IPv4/IPv6", Impact.HEAVY, 1000, () -> MONITOR.dualStackSec * 1000L, null, PAUSED);
        identity = orchestrator.task("public identity", Impact.HEAVY, 1250, () -> MONITOR.identitySec * 1000L, null, PAUSED);
        wan = orchestrator.task("WAN validator", Impact.HEAVY, 1500, () -> MONITOR.wanSec * 1000L, null, PAUSED);
        discovery = orchestrator.task("local inventory", Impact.HEAVY, 1750, () -> MONITOR.devicesSec * 1000L, null, PAUSED);
        pmtu = orchestrator.task("path MTU", Impact.HEAVY, 2000, () -> MONITOR.pmtuSec * 1000L, null, PAUSED);
        interference = orchestrator.task("interference", Impact.HEAVY, 2500, () -> MONITOR.interferenceSec * 1000L, null, PAUSED);
        upstream = orchestrator.task("upstream topology", Impact.HEAVY, 3000, () -> MONITOR.upstreamSec * 1000L, null, PAUSED);
        dnsGuard = orchestrator.task("DNS security", Impact.HEAVY, 3500, () -> MONITOR.dnsSecuritySec * 1000L, null, PAUSED);
        // WFP, SESIONES ETW, DHCP CRUDO Y AUDITORIA DE PUENTE: UNA RONDA PERIODICA, NUNCA UN HILO QUE DUERME ENTRE RONDAS.
        // ARRANCA DESPUES DEL ESCALON DE LAS SONDAS PARA NO COINCIDIR CON EL PRIMER INVENTARIO
        deep = orchestrator.task("deep diagnosis", Impact.HEAVY, 4500, () -> DEEP.intervalSec * 1000L, null, PAUSED);
        // ESCANER: SOLO PIDE LA TRAZA AL HILO DE LA VISTA Y EL TRAZADOR DE UN HILO LA MIDE COMO CUALQUIER OTRA
        scan = orchestrator.task("background trace", Impact.LIGHT, SCAN_DELAY_MS, () -> BACKGROUND.traceMin * 60_000L, null, PAUSED);
        // REGISTRO DE WINDOWS (SIN TRAFICO), ROUTER Y NAT (SSDP, SOAP, STUN Y SIP) Y SALUD TCP (BLOQUEA SU VENTANA ESTATS):
        // DESPUES DEL ESCALON DE ARRANQUE PARA NO COMPETIR CON EL PRIMER INVENTARIO NI CON LA VALIDACION WAN
        windowsLog = orchestrator.task("Windows events", Impact.HEAVY, 5000, () -> MONITOR.eventsSec * 1000L, null, PAUSED);
        router = orchestrator.task("router", Impact.HEAVY, 5500, () -> MONITOR.routerSec * 1000L, null, PAUSED);
        nat = orchestrator.task("NAT", Impact.HEAVY, 6000, () -> MONITOR.natSec * 1000L, null, PAUSED);
        tcp = orchestrator.task("TCP health", Impact.HEAVY, 6500, () -> MONITOR.tcpSec * 1000L, null, PAUSED);
        history.recording(BACKGROUND.scanner, System.currentTimeMillis());
        // LA FOTO SE PINTA SOLO SI LA INTERFAZ DE PRUEBAS NO CAMBIO DESDE QUE SE COMPUSO. OCULTA, LA VISTA NO SE TOCA
        diagnosis.listen(snapshot -> {
            long epoch = Diagnostics.selectionEpoch();
            view.post(() -> Orchestrator.publish(epoch, () -> {
                if (closed || mode != Mode.FULL || snapshot.revision() <= renderedRevision) return;
                renderedRevision = snapshot.revision();
                view.network(snapshot);
                Set<String> scopes = snapshot.adapters().stream().flatMap(adapter -> adapter.networks().stream())
                        .filter(network -> network.kind() == Segment.Kind.WAN || network.kind() == Segment.Kind.ONT
                                || network.kind() == Segment.Kind.UPSTREAM_ROUTER).map(Segment::id).collect(Collectors.toSet());
                boolean added = !upstreamScopes.containsAll(scopes);
                upstreamScopes = scopes;
                if (added) upstream.requestAfterCurrent();
            }));
        });
    }

    /** Devuelve el orquestador de tareas. */
    public Orchestrator orchestrator() { return orchestrator; }
    /** Devuelve el diagnóstico de red. */
    public NetworkDiagnosis diagnosis() { return diagnosis; }
    /** Devuelve el registro de eventos de conexión. */
    public ConnectionEvents events() { return events; }
    /** Devuelve la puerta de enlace IPv4 conocida. */
    public Ip gatewayV4() { return factsGatewayV4; }
    /** Devuelve el historial del escáner persistente. */
    public BackgroundHistory history() { return history; }
    /** Devuelve el perfil de tareas vigente. */
    public Mode mode() { return mode; }
    /** Devuelve desde cuándo (epoch ms) la vista y su árbol de pruebas no reciben resultados por estar fuera del modo completo, o 0. */
    public long frozenAt() { return frozenAt; }
    /** Devuelve la última salud TCP medida o null. */
    public TcpReport lastTcp() { return lastTcp; }
    /** Devuelve los últimos eventos de red del registro de Windows o null. */
    public EventReport lastEvents() { return lastEvents; }
    /** Devuelve la última revisión de enlace físico o null. */
    public LinkReport lastLink() { return lastLink; }
    /** Devuelve el último comportamiento NAT medido o null. */
    public NatResult lastNat() { return lastNat; }
    /** Devuelve la última prueba de SIP ALG o null. */
    public SipAlgResult lastSipAlg() { return lastSipAlg; }
    /** Devuelve el último estado UPnP IGD del router o null. */
    public UpnpResult lastUpnp() { return lastUpnp; }
    /** Devuelve la última prueba TR-064 del router o null. */
    public Tr064Result lastTr064() { return lastTr064; }
    /** Devuelve la última huella del router o null. */
    public FingerprintResult lastRouter() { return lastRouter; }

    /** Primer arranque del diagnóstico continuo: arma las tareas escalonadas del modo vigente y lanza la traza inicial. */
    public void start() {
        if (closed || started) return;
        started = true;
        restartProbes();
        runTrace();
    }

    /** Arranca el diagnóstico profundo en el proceso, que siempre está elevado, y solo en el modo completo. */
    public void startDeep() {
        if (SMOKE || closed || deepStarted) return;
        deepStarted = true;
        if (mode != Mode.FULL) return;
        view.deepProgress("Ejecutando…");
        deep.restart(this::deepTick);
    }

    /**
     * Cambia el perfil de tareas en el hilo de la vista. Reinicia las rondas con generación nueva, así lo medido para el
     * modo anterior ya no publica, interrumpe la traza en curso y al volver al modo completo traza de nuevo.
     */
    public synchronized void mode(Mode next) {
        if (closed || mode == next) return;
        Mode previous = mode;
        mode = next;
        if (next == Mode.FULL) frozenAt = 0;
        else if (previous == Mode.FULL) frozenAt = System.currentTimeMillis();
        LOGGER.info(IT, "Monitoring mode {} -> {}", previous, next);
        if (!started) return;
        invalidateTrace();
        restartProbes();
        if (deepStarted) {
            if (next == Mode.FULL) {
                view.deepProgress("Ejecutando…");
                deep.restart(this::deepTick);
            } else deep.stop();
        }
        syncHotVisor();
        if (next == Mode.FULL) runTrace();
    }

    /**
     * Aplica un borrador validado y reinicia lo que dependía de la configuración anterior: rondas, traza, metadatos de
     * equipos y resultados que ya no describen los valores nuevos.
     */
    public void configure(Draft draft, boolean persist) {
        boolean pingChanged = !PING.host.equals(draft.ping().host) || PING.family != draft.ping().family;
        boolean lanChanged = MONITOR.lanMs != draft.monitor().lanMs || LAN.conflictRetentionSec != draft.lan().conflictRetentionSec;
        boolean deepChanged = !DEEP.copy().equals(draft.deep());
        draft.apply(persist);
        if (pingChanged) {
            pingOverride = null;
            pingInterface = -1;
            pingGuid = "";
        }
        events.configure(true);
        diagnosis.clearMetadata();
        SystemInfo.invalidateNames();
        Topology.invalidateNames();
        if (lanChanged) {
            lanMonitor = new LanMonitor();
            DeepDiagnosis.DeepResult deepResult = lastDeepDiagnosis;
            if (deepResult != null) lanMonitor.updateDhcp(deepResult.dhcp());
        }
        invalidateTrace();
        lastPmtu = null;
        lastPmtuLogKey = "";
        view.pathMtu(null, null, 0);
        clearGatewayTests();
        // UN RESOLVER BORRADO DEBE DESAPARECER TAMBIEN DEL MODELO: SI NO, SEGUIA SALIENDO EN EL REPORTE PARA SIEMPRE
        Set<Ip> live = new HashSet<>();
        for (Dns resolver: DNS.resolvers) live.addAll(resolver.servers());
        health.keySet().retainAll(live);
        // EL ESCANER GRABA MIENTRAS SU AJUSTE ESTE ACTIVO Y SUS PERIODOS LOS RELEE restartProbes
        history.recording(BACKGROUND.scanner, System.currentTimeMillis());
        if (started) restartProbes();
        if (deepChanged && deepStarted && mode == Mode.FULL) deep.restart(this::deepTick);
        runTrace();
    }

    /** Fija la interfaz de pruebas (nula = automática) y descarta lo medido por la anterior. */
    public void select(Adapter nic) {
        invalidateTrace();
        pingOverride = null;
        pingInterface = -1;
        pingGuid = "";
        Orchestrator.select(nic == null ? "" : nic.guid());
        lastTrace = null;
        lastTraceLegs = List.of();
        lastTraceAt = lastEyeAt = lastPmtuAt = 0;
        lastEyeballs = null;
        lastPmtu = null;
        lastDeepDiagnosis = null;
        lastDeepDiagnosisAt = 0;
        clearGatewayTests();
        lanMonitor = new LanMonitor();
        // ANTES DEL ARRANQUE SOLO SE INVALIDA: start ARMA LAS SONDAS Y LA TRAZA CON LA SELECCION YA FIJADA
        if (started) restartProbes();
        if (deepStarted && mode == Mode.FULL) deep.restart(this::deepTick);
        runTrace();
    }

    /** Hace ping a una dirección por una interfaz concreta en lugar del destino configurado. */
    public void pingDevice(String target, int interfaceIndex, String guid) {
        pingOverride = target;
        pingInterface = interfaceIndex;
        pingGuid = guid;
        restartPing();
    }

    /** Reinicia el ping hacia el destino de la configuración tras un ping temporal a un dispositivo. */
    public void clearPingDevice() {
        pingOverride = null;
        pingInterface = -1;
        pingGuid = "";
        restartPing();
    }

    /**
     * Activa o libera una exclusividad: el ancho de banda suspende las sondas y la traza; al liberarla, la traza
     * pendiente y las rondas perdidas se retoman.
     */
    public void exclusive(Exclusive reason, boolean on) {
        if (on && tracing) invalidateTrace();
        orchestrator.exclusive(reason, on);
        syncHotVisor();
        if (!on && tracePending && !orchestrator.exclusive()) runTrace();
    }

    /** Selecciona el modo Hot Visor de la tarjeta de traza. */
    public void hotVisor(boolean on) {
        hotMode = on;
        syncHotVisor();
    }

    /** Tras cambiar la configuración del adaptador, vuelve a leer lo que depende de él sin esperar a su turno. */
    public void adapterChanged() {
        adapters.request();
        hardware.request();
        identity.request();
        wan.request();
        wifi.request();
    }

    /** Tras aplicar direcciones o DNS, actualiza los hechos de la ruta y la vista de rutas. */
    public void networkChanged() {
        refreshTopologyFacts();
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        List<Iphlp.IfStats> stats = AdapterFacts.stats();
        List<Ras.Connection> tunnels = Ras.connections();
        long at = System.currentTimeMillis();
        lastAdapters = snapshot;
        lastAdaptersAt = at;
        view.post(() -> { if (!closed) view.routes(snapshot, stats, tunnels, at); });
    }

    // ===================== TAREAS =====================

    // ARMA LAS TAREAS DEL MODO VIGENTE Y DETIENE EL RESTO. COMPLETO: TODO. ESCANER: PING, ADAPTADORES, PUERTA DE ENLACE,
    // EVENTOS DEL SISTEMA Y TRAZA PERIODICA. INACTIVO: NADA, SOLO RESPONDE EL MCP
    private synchronized void restartProbes() {
        if (closed) return;
        Mode current = mode;
        boolean full = current == Mode.FULL, scanner = current == Mode.SCANNER;
        LanMonitor currentLan = lanMonitor;
        LOGGER.info(IT, "Monitoring configured ({}): ping={} {} every={}ms timeout={}ms, gateway={}s, LAN={}ms, Internet={}s", current,
                PING.family, PING.host, scanner ? BACKGROUND.pingSec * 1000 : PING.intervalMs, PING.timeoutMs, MONITOR.gatewaySec,
                MONITOR.lanMs, MONITOR.dualStackSec);
        restartPing();
        restartDns();
        arm(adapters, full || scanner, this::adapterTick);
        arm(lan, full, run -> lanTick(run, currentLan));
        arm(systemEvents, full || scanner, this::systemEventsTick);
        arm(wifi, full, this::wifiTick);
        arm(hardware, full, this::hardwareTick);
        arm(gateway, full || scanner, this::refreshGatewayChecks);
        arm(eye, full, this::eyeballsTick);
        arm(identity, full, this::identityTick);
        arm(wan, full, this::wanTick);
        arm(discovery, full, run -> discoverTick(run, true));
        arm(pmtu, full, this::pmtuTick);
        arm(interference, full, this::interferenceTick);
        arm(upstream, full, run -> discoverTick(run, false));
        arm(scan, scanner, run -> view.post(() -> { if (run.current() && mode == Mode.SCANNER) runTrace(); }));
        // EL REGISTRO DE WINDOWS NO GENERA TRAFICO Y SUS INCIDENTES ALIMENTAN EL HISTORIAL: TAMBIEN CORRE CON EL ESCANER. LAS
        // PRUEBAS LARGAS CONSERVAN SU FASE: SOLO UN RESULTADO INVALIDADO (SELECCION, AJUSTES O RUTA) PIDE UNA RONDA PRONTO
        EventReport eventsAt = lastEvents;
        TcpReport tcpAt = lastTcp;
        arm(windowsLog, full || scanner, this::windowsEventsTick, eventsAt == null ? 0 : eventsAt.at(), MONITOR.eventsSec);
        arm(router, full, this::routerTick, lastRouterAt, MONITOR.routerSec);
        arm(nat, full, this::natTick, lastNatAt, MONITOR.natSec);
        arm(tcp, full, this::tcpTick, tcpAt == null ? 0 : tcpAt.at(), MONITOR.tcpSec);
    }

    // REARMA LA TAREA CON SU ACCION O LA DETIENE: DETENIDA, SUS PETICIONES SUELTAS NO CORREN
    private static void arm(Task task, boolean on, Action action) {
        if (on) task.restart(action);
        else task.stop();
    }

    // REARMA SIN ADELANTAR UN RESULTADO VIGENTE: EL PRIMER TURNO LLEGA CUANDO ESE RESULTADO CUMPLE SU PERIODO
    private static void arm(Task task, boolean on, Action action, long measuredAt, int periodSec) {
        if (!on) {
            task.stop();
            return;
        }
        long age = measuredAt <= 0 ? Long.MAX_VALUE : System.currentTimeMillis() - measuredAt;
        task.restart(action, age >= periodSec * 1000L ? 0 : periodSec * 1000L - age);
    }

    // (RE)ARRANCA EL MUESTREO PERIODICO CON EL INTERVALO ACTUAL Y LA VENTANA LIMPIA. EL ESCANER SIEMPRE MIDE EL DESTINO
    // CONFIGURADO A SU PROPIO INTERVALO Y EL MODO INACTIVO NO MIDE
    private void restartPing() {
        Mode current = mode;
        Ping selected = PING.copy();
        String override = current == Mode.FULL ? pingOverride : null;
        if (override != null) {
            selected.host = override;
            Ip literal = Ip.parse(override);
            selected.family = literal != null && literal.v6() ? Family.IPv6 : Family.IPv4;
        }
        if (current == Mode.SCANNER) selected.intervalMs = BACKGROUND.pingSec * 1000;
        Deque<Double> samples = new ArrayDeque<>();
        // LA GENERACION Y EL ESTADO SE REEMPLAZAN JUNTOS: NINGUN ECO ANTERIOR PUEDE REPUBLICARSE.
        synchronized (ping) {
            int index = override == null ? -1 : pingInterface;
            String guid = pingGuid;
            pingConfig = selected;
            if (current == Mode.IDLE) ping.stop();
            else ping.restart(run -> samplePing(run, selected, samples, index, guid, override == null));
            lastPing = null;
            lastPingAt = 0;
            events.resetPing(System.currentTimeMillis());
            String target = selected.host + (index > 0 ? " · interfaz " + index : "");
            view.post(() -> { if (!closed) view.pingTarget(target, override != null); });
        }
    }

    private void samplePing(Run run, Ping config, Deque<Double> samples, int interfaceIndex, String guid, boolean configured) {
        long eventEpoch = events.epoch();
        boolean available = interfaceIndex <= 0 || AdapterFacts.capture().nics().stream()
                .anyMatch(nic -> nic.ifIndex() == interfaceIndex && nic.guid().equalsIgnoreCase(guid) && nic.up());
        PingProbe.Result result = !available ? new PingProbe.Result(Ip.parse(config.host), -1, false, false)
                : interfaceIndex > 0 ? PingProbe.measure(config.host, interfaceIndex, config.timeoutMs)
                : PingProbe.measure(config.host, config.family == Family.IPv6, config.timeoutMs);
        double rtt = result.rtt();
        if (!run.current()) return;
        if (rtt < 0) {
            gateway.request();
            lan.request();
        }
        while (samples.size() >= config.count) samples.removeFirst();
        samples.addLast(rtt);
        int total = samples.size();
        double sum = 0, min = Double.MAX_VALUE, max = 0;
        int good = 0;
        for (double value: samples) {
            if (value < 0) continue;
            good++;
            sum += value;
            min = Math.min(min, value);
            max = Math.max(max, value);
        }
        double[] series = new double[good];
        int index = 0;
        for (double value: samples) if (value >= 0) series[index++] = value;
        int avg = good == 0 ? 0 : (int) Math.round(sum / good);
        int jitter = good < 2 ? 0 : (int) Math.round((max - min) / 2);
        int loss = (int) Math.round(100.0 * (total - good) / total);
        int lastMs = rtt < 0 ? 0 : (int) Math.round(rtt);
        int minMs = good == 0 ? 0 : (int) Math.round(min);
        int maxMs = good == 0 ? 0 : (int) Math.round(max);
        long at = System.currentTimeMillis();
        PingStats stats = new PingStats(lastMs, minMs, avg, maxMs, jitter, loss, series);
        run.publish(() -> {
            lastPing = stats;
            lastPingAt = at;
            events.ping(eventEpoch, config.host, result, config.timeoutMs, at);
            // EL HISTORIAL SOLO SIGUE AL DESTINO CONFIGURADO, NUNCA AL PING TEMPORAL DE UN DISPOSITIVO
            if (configured) history.ping(config.host, result, at);
            ui(run, ui -> ui.ping(stats));
        });
    }

    // REPROGRAMA DNS E INVALIDA LOS RESULTADOS DE LA CONFIGURACION ANTERIOR. FUERA DEL MODO COMPLETO NO SE CONSULTA
    private void restartDns() {
        resolvers.values().forEach(Task::close);
        resolvers.clear();
        health.clear();
        synchronized (lastDnsAggregates) {
            lastDnsAggregates.clear();
            lastDnsAt.clear();
        }
        if (mode != Mode.FULL) {
            dnsGuard.stop();
            return;
        }
        List<String> types = DNS.records;
        List<Dns> list = DNS.resolvers;
        String hostname = DNS.hostname;
        long delay = 600;
        for (Dns resolver: list) for (Ip ip: resolver.servers()) {
            Task task = orchestrator.task("DNS " + ip.text(), Impact.HEAVY, delay, () -> MONITOR.dnsSec * 1000L,
                    run -> resolverTick(run, resolver, ip, types, hostname), PAUSED);
            delay += 100;
            Task previous = resolvers.put(ip, task);
            if (previous != null) previous.close();
            task.restart();
        }
        dnsGuard.restart(run -> {
            if (list.isEmpty()) return;
            List<DnsHealth> measured = DnsGuard.sweep(list, hostname, true, TIMEOUTS.dnsMs);
            run.publish(() -> {
                for (DnsHealth current: measured) {
                    DnsHealth previous = health.put(current.ip(), current);
                    // SOLO SE REGISTRA SI CAMBIO ALGUNA SEÑAL DE SALUD FRENTE AL CICLO ANTERIOR (LA PRIMERA VEZ SIEMPRE)
                    if (previous == null || previous.hijack() != current.hijack() || previous.divergent() != current.divergent()
                            || previous.dns53Intercepted() != current.dns53Intercepted() || previous.dns53Untrusted() != current.dns53Untrusted()
                            || previous.dnssecValidates() != current.dnssecValidates() || previous.dnssecEnforces() != current.dnssecEnforces()
                            || previous.dnssecProbed() != current.dnssecProbed() || previous.dot() != current.dot()
                            || previous.doh() != current.doh() || previous.hostsShadowed() != current.hostsShadowed())
                        LOGGER.info(IT, "DNS guard {}: hijack={} divergent={} DoT={} DoH={}",
                                current.name(), current.hijack(), current.divergent(), current.dot(), current.doh());
                }
                ui(run, ui -> ui.dnsHealth(measured));
            });
        });
    }

    private void resolverTick(Run run, Dns resolver, Ip ip, List<String> types, String hostname) {
        if (types.isEmpty()) {
            ui(run, ui -> ui.resolver(ip, null));
            return;
        }
        long eventEpoch = events.epoch();
        int timeout = TIMEOUTS.dnsMs;
        long began = System.nanoTime();
        DnsAggregate measured = DnsCheck.check(ip, hostname, types, timeout);
        long elapsed = (System.nanoTime() - began) / 1_000_000;
        long at = System.currentTimeMillis();
        run.publish(() -> {
            synchronized (lastDnsAggregates) {
                lastDnsAggregates.put(ip, measured);
                lastDnsAt.put(ip, at);
            }
            events.dns(eventEpoch, resolver.name(), ip, hostname, measured, timeout, elapsed, at);
            ui(run, ui -> ui.resolver(ip, measured));
        });
    }

    private void eyeballsTick(Run run) {
        long eventEpoch = events.epoch();
        Adapter.Snapshot before = AdapterFacts.capture();
        String path = pathKey(before, AdapterFacts.stats());
        Adapter primary = Diagnostics.selected(before);
        Eyeballs.Report eyeballs = Eyeballs.run(primary != null && primary.hasGlobalV6());
        if (!path.equals(pathKey(AdapterFacts.capture(), AdapterFacts.stats()))) return;
        if (eyeballs.v4Ok() == 0 && eyeballs.v6Ok() == 0) {
            gateway.request();
            lan.request();
        }
        DualStack.Assessment assessment = DualStack.assess(primary, eyeballs);
        long at = System.currentTimeMillis();
        run.publish(() -> {
            lastEyeballs = eyeballs;
            lastDualStack = assessment;
            lastEyeAt = at;
            events.internet(eventEpoch, eyeballs, at);
            ui(run, ui -> ui.dualStack(assessment, eyeballs, at));
        });
    }

    // EL VALIDADOR WAN TRAZA SUS PROPIOS FLUJOS EN CADA RONDA; LAS RAMAS NUEVAS DISPARAN EL INVENTARIO DE SUS DISPOSITIVOS
    private void wanTick(Run run) {
        List<WanPath> paths = diagnosis.validateWans(run::current);
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        List<Ras.Connection> tunnels = Ras.connections();
        String host = hostName();
        run.publish(() -> publishTopologyRound(List.of(), snapshot, tunnels, host, run::current));
        Set<Ip> ips = new LinkedHashSet<>();
        for (WanPath path: paths) ips.addAll(path.publics());
        updatePublicProviders(ips, run);
    }

    private void lanTick(Run run, LanMonitor currentLan) {
        long eventEpoch = events.epoch();
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        List<Iphlp.IfStats> stats = AdapterFacts.stats();
        long now = System.currentTimeMillis();
        Iphlp.NeighborSnapshot neighbors = Iphlp.neighborSnapshot();
        LanAnomalies result = currentLan.sample(snapshot, stats, Iphlp.interfaces(),
                neighbors.ok() ? neighbors.neighbors() : null, lastGatewayChecks, System.nanoTime(), now);
        run.publish(() -> {
            lastLan = result;
            events.lan(eventEpoch, result);
            ui(run, ui -> ui.lan(result));
        });
    }

    // CONFLICTOS DE IP QUE WINDOWS ANOTO (TCPIP 4199): SE REGISTRAN EN EL MONITOR VIGENTE Y LA LAN SE MUESTREA YA
    private void systemEventsTick(Run run) {
        Tcpip4199.Poll poll = tcpip4199.poll();
        if (poll.events().isEmpty()) return;
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        List<Tcpip4199.Observation> conflicts = Tcpip4199.relevant(poll.events(), snapshot);
        if (conflicts.isEmpty()) return;
        // EL REGISTRO YA AVANZO SU MARCA: EL CONFLICTO VA AL MONITOR VIGENTE AUNQUE ESTA RONDA HAYA QUEDADO OBSOLETA
        long now = System.currentTimeMillis();
        lanMonitor.system4199(snapshot, conflicts, now);
        for (Tcpip4199.Observation conflict: conflicts)
            history.windows("Windows detectó un conflicto de IP: " + conflict.ip().text() + " en " + conflict.adapter()
                    + (conflict.foreignMac() == null ? "" : " con el equipo " + conflict.foreignMac().text()), now);
        lan.request();
    }

    // REGISTRO DE WINDOWS: EL SONDEO AVANZA SU MARCA AL LEER, ASI QUE LOS INCIDENTES NUEVOS SE ANOTAN AUNQUE LA RONDA YA NO
    // SEA VIGENTE. LOS CONFLICTOS TCPIP 4199 LOS ANOTA LA TAREA DE EVENTOS DEL SISTEMA CON SU ADAPTADOR Y SU MAC
    private void windowsEventsTick(Run run) {
        WindowsEvents.Update update = windowsReader.poll();
        int noted = 0;
        for (EventReport.Event event: update.fresh()) {
            boolean conflict = event.category() == EventReport.Category.IP_CONFLICT
                    && !(event.id() == 4199 && "Tcpip".equalsIgnoreCase(event.provider()));
            if (!event.incident() && !conflict) continue;
            if (noted++ == FRESH_NOTES) break;
            String origin = event.provider() + " " + event.id();
            events.log().note("Windows: " + event.explanation(), origin + (event.message().isBlank() ? "" : " · " + event.message()),
                    event.at());
            history.windows(event.explanation() + " (" + origin + ")", event.at());
        }
        EventReport report = update.report();
        if (!update.fresh().isEmpty())
            LOGGER.info(IT, "Windows events: {} new, {} incidents noted, verdict {} ({})", update.fresh().size(), noted,
                    report.state(), report.verdict());
        run.publish(() -> {
            lastEvents = report;
            ui(run, ui -> ui.windowsEvents(report));
        });
    }

    // ROUTER: UPnP Y TR-064 PRIMERO Y LA HUELLA DESPUES CON AMBOS. ORIGEN, PUERTA DE ENLACE Y MAC SALEN DE LA INTERFAZ DE
    // PRUEBAS Y UNA RUTA QUE CAMBIO DURANTE LA MEDICION DESCARTA LA RONDA
    private void routerTick(Run run) {
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        String path = pathKey(snapshot, AdapterFacts.stats());
        Adapter nic;
        try {
            nic = Diagnostics.selected(snapshot);
        } catch (IllegalArgumentException missing) {
            nic = null;
        }
        Ip gatewayIp = nic == null ? null : nic.gatewayV4();
        Ip source = gatewayIp == null ? null : nic.localV4(gatewayIp);
        int ifIndex = nic == null ? -1 : nic.ifIndex();
        Mac mac = null;
        for (LanMonitor.GatewayCheck check: lastGatewayChecks)
            if (check.ifIndex() == ifIndex && check.gateway().same(gatewayIp) && check.resolution() != null) mac = check.resolution().mac();
        UpnpResult upnp = Upnp.inspect(source, gatewayIp, LAN.upnpMs);
        if (!run.current()) return;
        Tr064Result tr064 = Tr064.inspect(source, gatewayIp, LAN.upnpMs);
        if (!run.current()) return;
        FingerprintResult fingerprint = RouterFingerprint.inspect(source, ifIndex, gatewayIp, mac, upnp, tr064, LAN.routerHttpMs);
        if (!run.current() || !path.equals(pathKey(AdapterFacts.capture(), AdapterFacts.stats()))) return;
        long at = System.currentTimeMillis();
        LOGGER.info(IT, "Router {} {} ({} %): {} | UPnP present={} wan={} doubleNat={} mappings={} | TR-064 present={} {}",
                fingerprint.vendor(), fingerprint.model(), fingerprint.confidence(), fingerprint.state(), upnp.present(),
                upnp.externalIp(), upnp.doubleNat(), upnp.mappings().size(), tr064.present(), tr064.state());
        run.publish(() -> {
            lastUpnp = upnp;
            lastTr064 = tr064;
            lastRouter = fingerprint;
            lastRouterAt = at;
            ui(run, ui -> ui.router(upnp, tr064, fingerprint));
        });
    }

    // NAT Y SIP ALG MIDEN DESDE LA INTERFAZ DE PRUEBAS. AMBOS QUIEREN LA SALIDA EN CALMA: VAN UNO DETRAS DEL OTRO
    private void natTick(Run run) {
        String path = pathKey(AdapterFacts.capture(), AdapterFacts.stats());
        NatResult behavior = NatBehavior.measure(TIMEOUTS.natMs);
        if (!run.current()) return;
        SipAlgResult sip = SipAlg.measure(TIMEOUTS.sipMs);
        if (!run.current() || !path.equals(pathKey(AdapterFacts.capture(), AdapterFacts.stats()))) return;
        long at = System.currentTimeMillis();
        LOGGER.info(IT, "NAT {} ({}): mapping={} filtering={} hairpin={} cgnat={} | SIP ALG {}", behavior.gaming(), behavior.classic(),
                behavior.mapping(), behavior.filtering(), behavior.hairpin(), behavior.cgnat(), sip.verdict());
        run.publish(() -> {
            lastNat = behavior;
            lastSipAlg = sip;
            lastNatAt = at;
            ui(run, ui -> ui.nat(behavior, sip));
        });
    }

    // ESTATS BLOQUEA ESTE HILO PESADO DURANTE SU VENTANA Y UNA RONDA INTERRUMPIDA POR EL ANCHO DE BANDA NO PUBLICA
    private void tcpTick(Run run) {
        TcpReport report = TcpHealth.sample(TcpHealth.DEFAULT_WINDOW_MS, TcpHealth.DEFAULT_FLOWS);
        if (report.outcome() == TcpReport.Outcome.CANCELLED || !run.current()) return;
        LOGGER.info(IT, "TCP health {}: retrans={} rtt={} ms flows={} | {}", report.outcome(), report.retransRatio(),
                report.smoothedRttMs(), report.sampled(), report.verdict());
        run.publish(() -> {
            lastTcp = report;
            ui(run, ui -> ui.tcp(report));
        });
    }

    // ROUTER Y NAT DESCRIBEN LA INTERFAZ DE PRUEBAS Y SU PUERTA DE ENLACE: OTRA SELECCION, CONFIGURACION O RUTA LOS INVALIDA
    private void clearGatewayTests() {
        lastNat = null;
        lastSipAlg = null;
        lastUpnp = null;
        lastTr064 = null;
        lastRouter = null;
        lastNatAt = lastRouterAt = 0;
        view.post(() -> {
            if (closed || mode != Mode.FULL) return;
            view.nat(null, null);
            view.router(null, null, null);
        });
    }

    private void pmtuTick(Run run) {
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        List<Iphlp.IfStats> stats = AdapterFacts.stats();
        String guid = effectiveGuid(snapshot, stats, false);
        String ipv6Guid = effectiveGuid(snapshot, stats, true);
        if (!Diagnostics.selectedGuid().isBlank()) guid = ipv6Guid = Diagnostics.selectedGuid();
        String path = pathKey(snapshot, stats);
        Adapter owner = null, ipv6Owner = null;
        if (snapshot != null) for (Adapter nic: snapshot.nics())
            if (guid.equalsIgnoreCase(nic.guid())) {
                owner = nic;
            } else if (ipv6Guid.equalsIgnoreCase(nic.guid())) ipv6Owner = nic;
        if (owner != null && owner.guid().equalsIgnoreCase(ipv6Guid)) ipv6Owner = owner;
        if (owner == null && Diagnostics.selectedGuid().isBlank() && snapshot != null && snapshot.primary() != null) {
            owner = snapshot.primary();
            guid = owner.guid();
        }
        Pmtu.PathMtu measured = owner == null || guid == null || guid.isBlank()
                ? new Pmtu.PathMtu(0, Pmtu.UNKNOWN, "", "Windows no informó una interfaz IPv4 efectiva; UAC no interviene en esta prueba")
                : Pmtu.discover(TRACE.host);
        Pmtu.refreshIpv6Paths(ipv6Owner);
        if (!path.equals(pathKey(AdapterFacts.capture(), AdapterFacts.stats()))) {
            LOGGER.debug(IT, "Discarded PMTU result because the active path changed during measurement");
            return;
        }
        long at = System.currentTimeMillis();
        Iphlp.PathSnapshot paths = Iphlp.pathSnapshot();
        String measuredGuid = owner == null ? "" : guid;
        int mtuV4 = owner == null ? 0 : owner.mtuV4();
        run.publish(() -> {
            lastPmtu = measured;
            lastPmtuAt = at;
            String key = measuredGuid + '|' + measured.target() + '|' + measured.mtu() + '|' + measured.verdict() + '|' + measured.reason();
            if (!key.equals(lastPmtuLogKey)) {
                lastPmtuLogKey = key;
                if (Pmtu.UNKNOWN.equals(measured.verdict()) || Pmtu.BLACK_HOLE.equals(measured.verdict()))
                    LOGGER.warn(IT, "Link signature {}: target={} mtu={} adapter={} reason={}", measured.verdict(),
                            measured.target(), measured.mtu(), measuredGuid, measured.reason());
                else LOGGER.info(IT, "Link signature {}: target={} mtu={} adapter={} reason={}", measured.verdict(),
                        measured.target(), measured.mtu(), measuredGuid, measured.reason());
            }
            ui(run, ui -> ui.pathMtu(paths, measured, mtuV4));
        });
    }

    private void refreshGatewayChecks(Run run) {
        long eventEpoch = events.epoch();
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        List<LanMonitor.GatewayCheck> checks = new ArrayList<>();
        if (snapshot != null) for (Adapter nic: snapshot.nics()) {
            if (nic != null && !Diagnostics.selectedGuid().isBlank() && !nic.guid().equalsIgnoreCase(Diagnostics.selectedGuid())) continue;
            if (nic == null || !nic.up() || !nic.physical()) continue;
            if (nic.gatewayV4() != null) {
                Iphlp.NeighborResolution resolution = Iphlp.resolveNeighbor(nic.ifIndex(), nic.gatewayV4());
                checks.add(new LanMonitor.GatewayCheck(nic.ifIndex(), nic.gatewayV4(), System.currentTimeMillis(), resolution));
            }
            if (nic.gatewayV6() != null) {
                int ifIndexV6 = nic.ipv6IfIndex() > 0 ? nic.ipv6IfIndex() : nic.ifIndex();
                Iphlp.NeighborResolution resolution = Iphlp.resolveNeighbor(ifIndexV6, nic.gatewayV6());
                checks.add(new LanMonitor.GatewayCheck(ifIndexV6, nic.gatewayV6(), System.currentTimeMillis(), resolution));
            }
        }
        run.publish(() -> {
            lastGatewayChecks = List.copyOf(checks);
            events.gateways(eventEpoch, checks);
            history.gateways(checks);
            if (checks.stream().anyMatch(check -> check.resolution() != null && check.resolution().checked()
                    && check.resolution().mac() == null)) lan.request();
        });
    }

    private void wifiTick(Run run) {
        WifiState state = Wifi.capture();
        long at = System.currentTimeMillis();
        lastWifi = state;
        run.publish(() -> {
            SystemInfo.Hardware previous = lastHardware;
            lastHardware = new SystemInfo.Hardware(previous == null ? null : previous.primary(), state);
            lastHardwareAt = at;
            ui(run, ui -> ui.wifi(state, at));
        });
    }

    private void adapterTick(Run run) {
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        List<Iphlp.IfStats> stats = AdapterFacts.stats();
        String path = pathKey(snapshot, stats);
        // LA E/S NATIVA (RAS, NOMBRE DEL EQUIPO) VA ANTES DE PUBLICAR: NUNCA CORRE BAJO EL BLOQUEO DE PUBLICACION
        List<Ras.Connection> tunnels = Ras.connections();
        String host = hostName();
        long at = System.currentTimeMillis();
        run.publish(() -> {
            String topologyKey = AdapterFacts.context(snapshot);
            boolean changed;
            synchronized (topologyLock) {
                TopologySource next = topologySource.next(topologyKey);
                changed = next != topologySource;
                if (changed) {
                    topologySource = next;
                    upstreamMeasured = false;
                }
            }
            if (changed) {
                discovery.request();
                upstream.request();
            }
            lastAdapters = snapshot;
            lastAdaptersAt = at;
            events.network(snapshot, stats, at);
            history.network(snapshot, stats, at);
            if (!path.equals(observedPath)) {
                // LA PRIMERA RUTA OBSERVADA NO ES UN CAMBIO: ROUTER Y NAT CONSERVAN SU TURNO ESCALONADO DE ARRANQUE
                boolean moved = !observedPath.isEmpty();
                observedPath = path;
                lastGatewayChecks = List.of();
                lastPmtu = null;
                lastPmtuLogKey = "";
                lastIdentity = null;
                lastUpstream = null;
                clearGatewayTests();
                ui(run, ui -> {
                    ui.pathMtu(null, null, 0);
                    ui.identity(null, "", "");
                    ui.providers(null);
                });
                pmtu.request();
                identity.request();
                wan.request();
                eye.request();
                gateway.request();
                // UNA RONDA EN VUELO DESCARTA SU RESULTADO DE LA RUTA ANTERIOR: LA NUEVA VA DETRAS DE ELLA, NO SE PIERDE
                if (moved) {
                    router.requestAfterCurrent();
                    nat.requestAfterCurrent();
                }
            }
            ui(run, ui -> ui.routes(snapshot, stats, tunnels, at));
            publishTopologyRound(List.of(), snapshot, tunnels, host, run::current);
        });
    }

    private static String pathKey(Adapter.Snapshot snapshot, List<Iphlp.IfStats> stats) {
        if (!Diagnostics.selectedGuid().isBlank()) return adapterPathKey(snapshot, Diagnostics.selectedGuid());
        return adapterPathKey(snapshot, effectiveGuid(snapshot, stats, false)) + "||"
                + adapterPathKey(snapshot, effectiveGuid(snapshot, stats, true));
    }

    // GUID DEL ADAPTADOR POR EL QUE LA CABECERA MUESTRA LA SALIDA DE ESA FAMILIA; VACIO SI NO HAY
    private static String effectiveGuid(Adapter.Snapshot snapshot, List<Iphlp.IfStats> stats, boolean v6) {
        Adapter effective = AdapterFacts.effective(snapshot, stats, v6);
        return effective == null ? "" : effective.guid();
    }

    private static String adapterPathKey(Adapter.Snapshot snapshot, String guid) {
        if (snapshot == null) return "";
        for (Adapter nic: snapshot.nics())
            if (guid.equalsIgnoreCase(nic.guid()))
                return guid + "|" + nic.gatewayV4() + "|" + nic.gatewayV6() + "|" + nic.unicastV4() + "|" + nic.unicastV6();
        return "";
    }

    private void identityTick(Run run) {
        Adapter.Snapshot before = AdapterFacts.capture();
        List<Iphlp.IfStats> stats = AdapterFacts.stats();
        String path = pathKey(before, stats);
        String guid = effectiveGuid(before, stats, false);
        String guidV6 = effectiveGuid(before, stats, true);
        String pathV6 = adapterPathKey(before, guidV6);
        PublicIdentity id = IdentityProbe.identity();
        Adapter.Snapshot after = AdapterFacts.capture();
        List<Iphlp.IfStats> afterStats = AdapterFacts.stats();
        if (!path.equals(pathKey(after, afterStats))
                || !guidV6.equals(effectiveGuid(after, afterStats, true))
                || !pathV6.equals(adapterPathKey(after, guidV6))) return;
        long at = System.currentTimeMillis();
        run.publish(() -> {
            lastIdentity = id;
            lastIdentityAt = at;
            ui(run, ui -> {
                Map<Ip, Asn> providers = new LinkedHashMap<>();
                if (id.asnV4() != null && id.publicV4() != null) providers.put(id.publicV4(), id.asnV4());
                if (id.asnV6() != null && id.publicV6() != null) providers.put(id.publicV6(), id.asnV6());
                ui.providers(providers);
                ui.identity(id, guid, guidV6);
            });
            maybeCgnatByPublic(run::current);
        });
        Set<Ip> ips = new LinkedHashSet<>();
        if (id.publicV4() != null) ips.add(id.publicV4());
        if (id.publicV6() != null) ips.add(id.publicV6());
        for (Adapter nic: before.nics()) {
            if (!nic.up()) continue;
            for (AssignedIp address: nic.unicastV6())
                if (address.ip().global()) ips.add(address.ip().identity());
        }
        updatePublicProviders(ips, run);
    }

    // CADA IP CONSERVA SU PROPIO ASN; UNA RESPUESTA FALLIDA SE REINTENTA EN LA SIGUIENTE RONDA.
    private void updatePublicProviders(Set<Ip> ips, Run run) {
        Map<Ip, Asn> providers = new LinkedHashMap<>();
        for (Ip ip: ips) {
            if (!run.current()) return;
            Asn provider = IdentityProbe.asnOf(ip);
            if (provider != null) providers.put(ip, provider);
        }
        ui(run, ui -> ui.providers(providers));
    }

    // EL INVENTARIO Y LA PRIMERA LECTURA CORREN EN LA RONDA PESADA; LA SEGUNDA LECTURA LA HACE UN TEMPORIZADOR LIGERO
    // LA MISMA MUESTRA EVALUA EL ENLACE FISICO DE CADA PUERTO: VELOCIDAD Y DUPLEX DE WMI (LECTURA PESADA) Y LOS DELTAS DE ERRORES
    private void hardwareTick(Run run) {
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        Adapter primary = snapshot.primary();
        List<NicHardware.NicDevice> devices = NicHardware.devices();
        WifiState known = lastWifi;
        WifiState radio = known == null ? Wifi.capture() : known;
        List<Iphlp.IfStats> before = Iphlp.ifStats();
        long sampled = System.nanoTime();
        // WMI SOLO SE RELEE SI CAMBIO EL CONJUNTO DE ENLACES (INTERFAZ, ESTADO DEL MEDIO Y VELOCIDAD) O CADA 10 MINUTOS
        StringBuilder key = new StringBuilder();
        for (Iphlp.IfStats stats: before) key.append(stats.ifIndex()).append(':').append(stats.mediaConnectState()).append(':')
                .append(stats.txSpeed()).append(';');
        LinkCache cache = linkCache;
        long now = System.currentTimeMillis();
        if (cache == null || !cache.key().contentEquals(key) || now - cache.at() >= LINK_REFRESH_MS)
            linkCache = cache = new LinkCache(key.toString(), now, LinkNegotiation.read());
        List<LinkNegotiation.Link> negotiated = cache.links();
        orchestrator.after(LAN.nicSampleMs, () -> {
            if (!run.current()) return;
            List<Iphlp.IfStats> after = Iphlp.ifStats();
            long elapsed = (System.nanoTime() - sampled) / 1_000_000L;
            SystemInfo.NicHealth health = SystemInfo.health(primary, devices, before, after, elapsed);
            SystemInfo.Hardware sample = new SystemInfo.Hardware(health, radio);
            int year = Year.now().getValue();
            long at = System.currentTimeMillis();
            LinkReport link = LinkLayer.assess(at, snapshot.nics(), negotiated, devices, before, after, elapsed, radio);
            logHardware(sample);
            run.publish(() -> {
                SystemInfo.Hardware previous = lastHardware;
                lastHardware = new SystemInfo.Hardware(health, previous == null ? sample.wifi() : previous.wifi());
                lastHardwareAt = at;
                lastLink = link;
                ui(run, ui -> {
                    ui.nic(health, devices, year, at);
                    ui.link(link);
                });
            });
        });
    }

    private void interferenceTick(Run run) {
        Interference result = Interference.capture();
        long at = System.currentTimeMillis();
        WifiState radio = lastWifi;
        boolean wireless = (radio == null ? Wifi.capture() : radio).present();
        TlsInspect.Verdict tls = result.tls();
        RootStore.Audit roots = result.roots();
        ProxyConfig.ProxyState proxy = result.proxy();
        List<NetServices.Service> down = NetServices.stoppedButShouldRun(result.services(), wireless);
        LOGGER.info(IT, "Interference: TLS={} flagged={} | roots LM={} CU={} userInstalled={} suspicious={} expired={} | wpad={} pac={} | servicesDown={} | etw={} ({})",
                tls.overall(), tls.flaggedHosts(), roots.lmTotal(), roots.cuTotal(), roots.userInstalled().size(),
                roots.suspicious().size(), roots.expired(), proxy.wpadResolves(), proxy.pacProbe().isBlank() ? "none" : proxy.pacProbe(),
                down.stream().map(NetServices.Service::name).toList(), result.etw().available(), result.etw().reason());
        run.publish(() -> {
            lastInterference = result;
            lastInterferenceAt = at;
            ui(run, ui -> ui.interference(result, wireless));
        });
    }

    // VUELCA LA FOTO DE HARDWARE AL LOG (info): DRIVER, VELOCIDAD, ESTADO DE MEDIO Y ERRORES/DESCARTES DEL NIC, Y EL WIFI
    private static void logHardware(SystemInfo.Hardware hw) {
        SystemInfo.NicHealth h = hw.primary();
        if (h != null) {
            NicHardware.NicDevice d = h.device();
            Iphlp.IfStats s = h.stats();
            LOGGER.info(IT, "NIC {} link={}bps mediaState={} driver={} {} ({}) problem={} err(in/out)={}/{} disc(in/out)={}/{} errRate={}/{}s discRate={}/{}s",
                    h.nic().description(), s != null ? s.txSpeed() : -1, s != null ? s.mediaConnectState() : -1,
                    d != null ? d.driverProvider() : "?", d != null ? d.driverVersion() : "?",
                    d != null ? d.driverDate() : "?", d != null ? d.problemText() : "?",
                    s != null ? s.inErrors() : -1, s != null ? s.outErrors() : -1,
                    s != null ? s.inDiscards() : -1, s != null ? s.outDiscards() : -1,
                    h.inErrorsPerSec(), h.outErrorsPerSec(), h.inDiscardsPerSec(), h.outDiscardsPerSec());
        }
        WifiState w = hw.wifi();
        if (w.present() && w.connected() && w.link() != null) {
            WifiLink l = w.link();
            LOGGER.info(IT, "WiFi {} bssid={} {} sig={}% rx={}kbps tx={}kbps {}/{} ch={} {} coChannel={} contention={} bss={} aps={}",
                    l.ssid(), l.bssid(), l.phy(), l.signalPct(), l.rxKbps(), l.txKbps(), l.auth(), l.cipher(),
                    l.channel(), l.band(), w.coChannel(l.band(), l.channel()), w.currentContention(),
                    w.scan().size(), w.accessPoints().size());
        } else if (w.present()) {
            LOGGER.info(IT, "WiFi present but not connected (visible APs={})", w.scan().size());
        }
    }

    private void deepTick(Run run) {
        NexusConfig.Deep config = DEEP.copy();
        String rejected = config.error();
        if (!rejected.isEmpty()) {
            // UNA FOTO DE PARAMETROS RECHAZADA SOLO OMITE ESTA RONDA; LA TAREA SIGUE ARMADA
            LOGGER.warn(IT, "deep round skipped: {}", rejected);
            return;
        }
        ui(run, ui -> ui.deepProgress("Ejecutando…"));
        DeepDiagnosis.DeepResult result = DeepDiagnosis.run(config);
        if (!config.equals(DEEP.copy())) return;
        long at = System.currentTimeMillis();
        LOGGER.info(IT, "Deep diagnosis: state={} wfpOpened={} code={} bridge={} evidence={}",
                result.state(), result.wfpEngineOpened(), result.wfpCode(),
                result.bridgeAudit() != null ? result.bridgeAudit().verdict() : "none",
                result.bridgeAudit() != null ? result.bridgeAudit().reason() : "sin datos");
        run.publish(() -> {
            lastDeepDiagnosis = result;
            lastDeepDiagnosisAt = at;
            if (result.dhcp() != null) lanMonitor.updateDhcp(result.dhcp());
            ui(run, ui -> ui.deep(result));
        });
    }

    // LAS SONDAS MIDEN FUERA DEL BLOQUE DE PUBLICACION: UNA WAN LENTA NO DETIENE EL INVENTARIO LOCAL.
    private void discoverTick(Run run, boolean localRound) {
        if (closed) return;
        refreshTopologyFacts();
        String capturedSource = AdapterFacts.context(AdapterFacts.capture());
        TopologySource source;
        synchronized (topologyLock) {
            source = topologySource.next(capturedSource);
            if (source != topologySource) {
                topologySource = source;
                upstreamMeasured = false;
            }
        }
        BooleanSupplier current = () -> run.current() && !closed && source == topologySource && !Thread.currentThread().isInterrupted();
        if (!current.getAsBoolean()) return;
        NetworkDiagnosis.Discovery found = diagnosis.discover(localRound, current);
        if (found == null || !current.getAsBoolean() || !source.key().equals(found.context())) return;
        TopologyUpstream evidence = found.upstream();
        List<Ras.Connection> tunnels = Ras.connections();
        String host = hostName();
        // ORDEN UNICO DE BLOQUEOS: PUBLICACION, TAREA Y DESPUES TOPOLOGIA.
        run.publish(() -> {
            synchronized (topologyLock) {
                if (!current.getAsBoolean()) return;
                if (!localRound) {
                    upstreamMeasured = true;
                    recordUpstream(evidence, current);
                }
                publishTopologyRound(found.subnets(), found.adapters(), tunnels, host, current);
            }
        });
        if (localRound && !upstreamMeasured) upstream.request();
    }

    // ACTUALIZA EL ORIGEN DEL RESCAN CON LA IP/GATEWAY VIGENTES PARA NO BARRER UNA RED QUE YA NO ES LA ACTUAL
    private void refreshTopologyFacts() {
        TopologySource epoch = topologySource;
        Adapter primary = AdapterFacts.capture().primary();
        Ip local = primary == null ? null : primary.localV4();
        factsLocalV4 = local;
        factsGatewayV4 = primary == null ? null : primary.gatewayV4();
        factsHost = SystemInfo.hostName();
        // UNA IPV4 DEL ESPACIO COMPARTIDO (100.64/10) EN EL PROPIO EQUIPO YA ES LA RED DEL OPERADOR: CGNAT DIRECTO
        view.post(() -> {
            if (!closed && epoch == topologySource && local != null && local.scope() == Ip.Scope.SHARED)
                view.cgnat(TopologyUpstream.CgnatCriterion.SHARED_RANGE);
        });
    }

    // EL NOMBRE DEL EQUIPO PUEDE CONSULTAR DNS: LO LEE EL INVENTARIO (TAREA PESADA) Y LAS DEMAS RONDAS SOLO LO REUTILIZAN,
    // ASI NUNCA BLOQUEA EL HILO LIGERO NI CORRE BAJO EL BLOQUEO DE PUBLICACION
    private String hostName() {
        String host = factsHost;
        return host == null ? "" : host;
    }

    // PUBLICA Y RECONCILIA LA MISMA FOTO COMPLETA: NO SE ELIMINA UNA RAMA ANTES DE HABER PUBLICADO TODA LA RONDA NUEVA
    private void publishTopologyRound(List<Segment> round, Adapter.Snapshot snapshot, List<Ras.Connection> tunnels,
                                      String host, BooleanSupplier current) {
        synchronized (topologyLock) {
            if (!current.getAsBoolean()) return;
            diagnosis.publish(round, snapshot, tunnels, host);
            NetworkMap.Frame frame = diagnosis.frame();
            // ENRIQUECIMIENTO DE DISPOSITIVOS (OUI + DNS INVERSO + SERVICIOS): SOLO ENCOLA EN EL ABANICO, NO ESPERA
            for (Segment subnet: frame.nodes().stream().sorted(Comparator.comparingInt(node -> node.kind().local() ? 0 : 1)).toList())
                if (frame.measured().contains(subnet.id()))
                    diagnosis.enrich(subnet, lastAdapters, enrichment, Threads.light(), LAN.enrichBudgetSec * 1000L, current, ignored -> {});
        }
    }

    // ===================== TRAZA Y HOT VISOR =====================

    /**
     * Pide una traza; antes del arranque, con una en curso o con una exclusividad activa queda pendiente y se retoma
     * sola.
     */
    public void runTrace() {
        if (closed) return;
        if (!started || tracing || orchestrator.exclusive() || mode == Mode.IDLE) {
            tracePending = true;
            return;
        }
        NexusConfig.Trace config = TRACE.copy();
        // EN SEGUNDO PLANO NADIE LEE LOS NOMBRES: SIN DNS INVERSO LA TRAZA PERIODICA GENERA MENOS TRAFICO
        boolean full = mode == Mode.FULL;
        if (!full) config.resolve = false;
        long generation = ++traceGeneration;
        tracePending = false;
        tracing = true;
        clearTrace();
        String host = config.host;
        if (full) view.trace(List.of(), false, "→ " + host + " · analizando…", false);
        boolean ipv6 = config.family == Family.IPv6;
        Ip literal = Ip.parse(host);
        boolean traceV4Mapped = ipv6 && literal != null && !literal.v6();
        // v4-EN-v6: tracert -6 CONTRA UNA v4-MAPEADA NO RUTEA; SE HACE -4 REAL Y SE PINTA COMO ::ffff: EN LA VISTA
        boolean flag6 = ipv6 && !traceV4Mapped;
        view.traceBusy(true);
        tracer.execute(() -> {
            synchronized (traceLock) {
                traceWorker = Thread.currentThread();
            }
            try {
                if (generation != traceGeneration) return;
                Adapter.Snapshot traceSource = AdapterFacts.capture();
                String context = AdapterFacts.context(traceSource);
                LOGGER.info(IT, "Traceroute started: target={} family={} generation={}", host, flag6 ? "IPv6" : "IPv4", generation);
                List<Traceroute.Leg> completed = trace.measure(config, flag6, legs -> {
                    if (generation != traceGeneration || closed || orchestrator.exclusive()) return;
                    List<Traceroute.Leg> snapshot = List.copyOf(legs);
                    List<Hop> traced = legs.isEmpty() ? List.of() : List.copyOf(legs.getLast().hops());
                    view.post(() -> {
                        if (closed || generation != traceGeneration || orchestrator.exclusive()) return;
                        lastTraceLegs = snapshot;
                        lastTrace = traced;
                        lastTraceAt = System.currentTimeMillis();
                        if (mode == Mode.FULL) view.trace(snapshot, traceV4Mapped, "→ " + host + " · "
                                + snapshot.stream().mapToInt(leg -> (int) leg.hops().stream().filter(Hop::complete).count()).sum() + " saltos", false);
                    });
                });
                boolean changed = !context.equals(AdapterFacts.context(AdapterFacts.capture()));
                LOGGER.info(IT, "Traceroute finished: target={} legs={} networkChanged={} generation={}", host, completed.size(), changed, generation);
                view.post(() -> {
                    if (closed || generation != traceGeneration || orchestrator.exclusive()) return;
                    if (changed) {
                        tracePending = true;
                        clearTrace();
                        if (mode == Mode.FULL)
                            view.trace(List.of(), false, "→ " + host + " · la conexión cambió, reintentando…", false);
                    } else {
                        lastTraceLegs = List.copyOf(completed);
                        lastTrace = completed.isEmpty() ? List.of() : List.copyOf(completed.getLast().hops());
                        lastTraceAt = System.currentTimeMillis();
                        hotLegs = lastTraceLegs;
                        syncHotVisor();
                        history.trace(host, lastTrace, lastTraceAt);
                        if (mode == Mode.FULL) view.trace(completed, traceV4Mapped, "→ " + host + " · "
                                + (completed.stream().allMatch(leg -> leg.hops().isEmpty()) ? "sin respuesta" : "traza completada"), true);
                    }
                });
                // EL INVENTARIO INICIAL NO INVALIDA UNA MEDICIÓN DE LA MISMA RED. EN SEGUNDO PLANO LA TOPOLOGIA NO SE ALIMENTA
                TopologySource traceEpoch = topologySource;
                if (mode == Mode.FULL && !changed && generation == traceGeneration && traceEpoch.key().equals(context))
                    feedTopology(completed.isEmpty() ? List.of() : completed.getLast().hops().stream()
                            .filter(Hop::ok).map(Hop::ip).toList(), config, generation, traceSource, traceEpoch);
            } catch (IOException | RuntimeException | LinkageError e) {
                LOGGER.warn(IT, "traceroute failed", e);
                view.post(() -> {
                    if (!closed && generation == traceGeneration) {
                        clearTrace();
                        if (mode == Mode.FULL) view.trace(List.of(), false, "→ " + host + " · error: " + Text.dash(e.getMessage()), false);
                    }
                });
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                view.post(() -> {
                    if (!closed && generation == traceGeneration) {
                        clearTrace();
                        if (mode == Mode.FULL) view.trace(List.of(), false, "→ " + host + " · interrumpida", false);
                    }
                });
            } finally {
                synchronized (traceLock) {
                    traceWorker = null;
                    Thread.interrupted();
                }
                view.post(() -> {
                    tracing = false;
                    if (closed) return;
                    view.traceBusy(false);
                    if (tracePending) runTrace();
                });
            }
        });
    }

    private void invalidateTrace() {
        traceGeneration++;
        tracePending = true;
        clearTrace();
        synchronized (traceLock) {
            if (traceWorker != null) traceWorker.interrupt();
        }
    }

    private void clearTrace() {
        lastTrace = null;
        lastTraceLegs = List.of();
        lastTraceAt = 0;
        hotLegs = List.of();
        syncHotVisor();
    }

    // LA EVIDENCIA CGNAT DE LA TRAZA NO REEMPLAZA LAS RAMAS CONFIRMADAS POR VARIAS SONDAS.
    private void feedTopology(List<Ip> ips, NexusConfig.Trace config, long generation, Adapter.Snapshot source, TopologySource epoch) {
        BooleanSupplier current = () -> generation == traceGeneration && epoch == topologySource
                && !closed && !orchestrator.exclusive() && !Thread.currentThread().isInterrupted();
        if (!current.getAsBoolean()) return;
        upstream.request();
        boolean ipv6 = config.family == Family.IPv6;
        // UN DESTINO INTERNO (RFC 1918 O CGNAT) NUNCA CRUZA LA SALIDA PUBLICA: SU TRAZA NO DESCRIBE EL CAMINO A INTERNET
        Ip literal = Ip.parse(config.host);
        if (ipv6 || literal != null && (literal.v6() || literal.scope().internal()) || ips.isEmpty() || source == null) return;
        Adapter primary = source.primary();
        if (primary == null || !AdapterFacts.context(source).equals(AdapterFacts.context(AdapterFacts.capture()))) return;
        TopologyUpstream evidence = Topology.emitUpstream(primary.localV4(), primary.gatewayV4(), ips, ignored -> {});
        if (current.getAsBoolean() && AdapterFacts.context(source).equals(AdapterFacts.context(AdapterFacts.capture())))
            recordUpstream(evidence, current);
    }

    // RESULTADO DE LA TRAZA, COMPARTIDO POR EL CLICK MANUAL Y EL REFRESCO PERIODICO DE LA TOPOLOGIA
    private void recordUpstream(TopologyUpstream up, BooleanSupplier current) {
        if (up == null) return;
        synchronized (topologyLock) {
            if (!current.getAsBoolean()) return;
            lastUpstream = up;
        }
        // CADA CRITERIO CGNAT DE LA TRAZA (a/b) SE ENRUTA CON SU EVIDENCIA; NUNCA UN BOOLEANO SIN MOTIVO
        for (TopologyUpstream.CgnatCriterion criterion: up.reasons()) view.post(() -> {
            if (current.getAsBoolean()) view.cgnat(criterion);
        });
        if (up.egressAsn() != null) view.post(() -> {
            if (current.getAsBoolean()) view.egressAsn(up.egressAsn().label());
        });
        maybeCgnatByPublic(current);
    }

    // CRITERIO CGNAT (c): EL PRIMER SALTO PUBLICO ESTA EN EL MISMO AS QUE LA IP PUBLICA, CON CAPA PRIVADA POR ENCIMA
    private void maybeCgnatByPublic(BooleanSupplier current) {
        TopologyUpstream up = lastUpstream;
        PublicIdentity id = lastIdentity;
        if (up != null && id != null && Topology.cgnatByAsn(up.privateLevels(), up.egressAsn(), id.asnV4()))
            view.post(() -> {
                if (current.getAsBoolean()) view.cgnat(TopologyUpstream.CgnatCriterion.SAME_ASN);
            });
    }

    // UNICA PUERTA DE HOT VISOR: SONDEA SOLO CON LA ULTIMA TRAZA COMPLETA Y SIN EXCLUSIVIDAD. TODA TRANSICION ARRANCA
    // O DETIENE SU TAREA Y RETIENE O SUELTA EL PING; CORRE EN EL HILO DE LA VISTA
    private void syncHotVisor() {
        if (!view.onViewThread()) {
            view.post(this::syncHotVisor);
            return;
        }
        List<HotVisor.Target> targets = hotLegs.isEmpty() ? List.of() : HotVisor.targets(hotLegs);
        boolean want = hotMode && !closed && mode == Mode.FULL && !orchestrator.exclusive() && !targets.isEmpty();
        if (want && hotServed != hotLegs) {
            hotServed = hotLegs;
            // LA CADENCIA DE UN SEGUNDO NO ADMITE LA ESPERA LARGA DE LA TRAZA: EL VISOR USA SU PROPIO TOPE POR SONDA
            int timeout = Math.min(TIMEOUTS.traceHopMs, HotVisor.TIMEOUT_MS);
            hot.restart(run -> {
                List<HotVisor.Row> rows = HotVisor.rows(HotVisor.measure(targets, timeout, hops, run::current));
                if (run.current()) ui(run, ui -> { if (hotActive) ui.hotVisor(rows); });
            });
        } else if (!want && hotServed != null) {
            hotServed = null;
            hot.stop();
        }
        if (hotMode && !want && !closed) view.hotVisorPaused(orchestrator.exclusive(Exclusive.BANDWIDTH));
        if (want == hotActive) return;
        hotActive = want;
        if (!closed) view.pingPaused(want);
        ping.hold(want);
    }

    // ===================== REPORTE Y CIERRE =====================

    /** Reúne los resultados vigentes con los de las acciones del usuario (ancho de banda y puertos) para el reporte. */
    public ReportInput report(BandwidthResult bandwidth, long bandwidthAt, BufferbloatResult bloat, long bloatAt,
                              PortScanner.Summary portScan, List<Integer> openPorts, long portScanAt) {
        Draft settings = Draft.current();
        PingStats pingStats;
        long pingAt;
        synchronized (ping) {
            settings.ping().host = pingConfig.host;
            settings.ping().family = pingConfig.family;
            pingStats = lastPing;
            pingAt = lastPingAt;
        }
        Map<Ip, DnsAggregate> dnsAggregates;
        Map<Ip, Long> dnsAt;
        synchronized (lastDnsAggregates) {
            dnsAggregates = Map.copyOf(lastDnsAggregates);
            dnsAt = Map.copyOf(lastDnsAt);
        }
        return new ReportInput(System.currentTimeMillis(), factsHost, lastIdentity, lastUpstream,
                factsLocalV4, factsGatewayV4, lastIdentityAt, lastAdapters, lastAdaptersAt,
                lastPmtu, lastPmtuAt, bloat, bloatAt, lastEyeballs, lastDualStack, lastEyeAt, pingStats,
                pingAt, lastTrace, lastTraceLegs, lastTraceAt, bandwidth, bandwidthAt, lastHardware, lastHardwareAt,
                lastLan, dnsAggregates, dnsAt, List.copyOf(health.values()), lastInterference, lastInterferenceAt,
                lastDeepDiagnosis, lastDeepDiagnosisAt, lastLink, lastTcp, lastEvents, lastNat, lastSipAlg, lastNatAt,
                lastUpnp, lastTr064, lastRouter, lastRouterAt, portScan, openPorts, portScanAt,
                events.log().entries(), diagnosis.snapshot(), settings);
    }

    // LA VISTA SOLO RECIBE RESULTADOS DE UNA RONDA AUN VIGENTE CUANDO SU HILO LOS EJECUTA. CON LA VENTANA OCULTA (FUERA DEL
    // MODO COMPLETO) EL MODELO SE CONSERVA Y LOS NODOS NO SE TOCAN
    private void ui(Run run, Consumer<View> update) {
        if (mode != Mode.FULL) return;
        view.post(() -> run.publish(() -> { if (!closed && mode == Mode.FULL) update.accept(view); }));
    }

    // CIERRE DETERMINISTA: PRIMERO SUELTA LOS SOCKETS DEL VALIDADOR Y LOS LOTES, DESPUES ESPERA ACOTADO A LOS HILOS PESADOS
    @Override
    public void close() {
        if (closed) return;
        closed = true;
        hotActive = false;
        invalidateTrace();
        tracer.shutdownNow();
        diagnosis.close();
        enrichment.shutdownNow();
        hops.shutdownNow();
        orchestrator.close();
        history.close();
    }
}
