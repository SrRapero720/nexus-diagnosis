package mx.nexus.diagnosis.orchestrator;

import mx.nexus.diagnosis.component.AdapterFacts;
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
import mx.nexus.diagnosis.component.NetworkMap;
import mx.nexus.diagnosis.component.PingProbe;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.PortScanner;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.component.Topology;
import mx.nexus.diagnosis.component.Traceroute;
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
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.PingStats;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.WanPath;
import mx.nexus.diagnosis.data.WifiLink;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Tcpip4199;
import mx.nexus.diagnosis.nativebridge.Wifi;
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

    /** Destino de los resultados; cada método corre en el hilo de la vista y solo con resultados vigentes. */
    public interface View {
        /** Ejecuta la acción en el hilo de la vista. */
        void post(Runnable action);

        /** Indica si el llamador ya está en el hilo de la vista. */
        boolean onViewThread();

        void network(Computer snapshot);
        void ping(PingStats stats);
        /** Destino visible del ping; {@code override} indica una IP temporal de dispositivo en lugar de la configurada. */
        void pingTarget(String text, boolean override);
        void pingPaused(boolean paused);
        void dualStack(DualStack.Assessment assessment, Eyeballs.Report eyeballs, long at);
        void lan(LanAnomalies lan);
        void pathMtu(Iphlp.PathSnapshot paths, Pmtu.PathMtu measured, int mtuV4);
        void wifi(WifiState wifi, long at);
        void routes(Adapter.Snapshot adapters, List<Iphlp.IfStats> stats, List<Ras.Connection> tunnels, long at);
        void identity(PublicIdentity identity, String guid, String guidV6);
        void providers(Map<Ip, Asn> providers);
        void nic(SystemInfo.NicHealth primary, List<NicHardware.NicDevice> devices, int year, long at);
        void interference(Interference result, boolean wifi);
        void deep(DeepDiagnosis.DeepResult result);
        void deepProgress(String text);
        void cgnat(TopologyUpstream.CgnatCriterion criterion);
        void egressAsn(String label);
        /** Latencia de un resolver; {@code measured} nulo indica que no hay tipos de registro que consultar. */
        void resolver(Ip ip, DnsAggregate measured);
        void dnsHealth(List<DnsHealth> health);
        void hotVisor(List<HotVisor.Row> rows);
        /** Hot Visor seleccionado pero en espera: de una traza completa o del fin del ancho de banda. */
        void hotVisorPaused(boolean bandwidth);
        /** Traza en curso o terminada ({@code complete}); los tramos llegan crudos y la vista los une en un trayecto. */
        void trace(List<Traceroute.Leg> legs, boolean v4Mapped, String status, boolean complete);
        void traceBusy(boolean busy);
    }

    /** Medición de la traza; las pruebas la sustituyen por un transporte determinista. */
    @FunctionalInterface
    public interface Trace {
        List<Traceroute.Leg> measure(NexusConfig.Trace config, boolean ipv6, Consumer<List<Traceroute.Leg>> progress)
                throws IOException, InterruptedException;
    }

    // LA EPOCA DISTINGUE UNA NUEVA CONEXION AUNQUE WINDOWS RECUPERE LAS MISMAS DIRECCIONES A→B→A.
    record TopologySource(String key, long generation) {
        TopologySource next(String source) {
            return key.equals(source) ? this : new TopologySource(source, generation + 1);
        }
    }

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
            interference, upstream, dnsGuard, deep;
    private final Map<Ip, Task> resolvers = new ConcurrentHashMap<>();
    private final Object topologyLock = new Object();
    private final Tcpip4199 tcpip4199 = new Tcpip4199();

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

    public Monitoring(View view, Trace trace) {
        this.view = view;
        this.trace = trace;
        events.configure(false);
        Orchestrator.select("");
        // EL ESCALON ESPACIA EL PRIMER TURNO DE CADA TAREA PESADA PARA QUE EL ARRANQUE NO DISPARE TODAS LAS SONDAS A LA VEZ
        adapters = orchestrator.task("adapters", Impact.LIGHT, 0, () -> MONITOR.adaptersSec * 1000L, this::adapterTick, PAUSED);
        lan = orchestrator.task("LAN", Impact.LIGHT, 100, () -> MONITOR.lanMs, null, PAUSED);
        // EL REGISTRO DE EVENTOS SE LEE DEL MAS NUEVO HACIA ATRAS HASTA LA LECTURA ANTERIOR; AUN ASI ES E/S DEL SISTEMA
        systemEvents = orchestrator.task("system events", Impact.HEAVY, 200, () -> SYSTEM_EVENTS_MS, this::systemEventsTick, PAUSED);
        // EL WI-FI SOLO LEE LA LISTA QUE YA TIENE EL SERVICIO WLAN (NO ESCANEA) Y SIGUE VIVO DURANTE EL ANCHO DE BANDA. ES
        // PESADA: ~1 ms EN REGIMEN, PERO ABRIR EL SERVICIO TARDA ~0.8 s Y UNA CONSULTA PUEDE ESPERAR A UN ESCANEO EN CURSO
        wifi = orchestrator.task("Wi-Fi", Impact.HEAVY, 150, () -> WIFI.refreshSec * 1000L, this::wifiTick);
        // EL INVENTARIO SETUPAPI TARDA DECENAS DE ms: VA AL POOL PESADO; LA SEGUNDA LECTURA DE CONTADORES (3 ms) LA
        // PROGRAMA UN TEMPORIZADOR LIGERO, ASI NINGUN HILO DUERME ENTRE AMBAS
        hardware = orchestrator.task("NIC hardware", Impact.HEAVY, 4000, () -> MONITOR.nicSec * 1000L, this::hardwareTick, PAUSED);
        ping = orchestrator.task("ping", Impact.HEAVY, 0, () -> pingConfig.intervalMs, null, PAUSED);
        hot = orchestrator.task("hot visor", Impact.HEAVY, 0, () -> HotVisor.INTERVAL_MS, null, PAUSED);
        // ResolveIpNetEntry2 ESPERA HASTA ~3 s A UNA PUERTA DE ENLACE QUE NO RESPONDE
        gateway = orchestrator.task("gateway", Impact.HEAVY, 400, () -> MONITOR.gatewaySec * 1000L, this::refreshGatewayChecks, PAUSED);
        eye = orchestrator.task("IPv4/IPv6", Impact.HEAVY, 1000, () -> MONITOR.dualStackSec * 1000L, this::eyeballsTick, PAUSED);
        identity = orchestrator.task("public identity", Impact.HEAVY, 1250, () -> MONITOR.identitySec * 1000L, this::identityTick, PAUSED);
        wan = orchestrator.task("WAN validator", Impact.HEAVY, 1500, () -> MONITOR.wanSec * 1000L, this::wanTick, PAUSED);
        discovery = orchestrator.task("local inventory", Impact.HEAVY, 1750, () -> MONITOR.devicesSec * 1000L, run -> discoverTick(run, true), PAUSED);
        pmtu = orchestrator.task("path MTU", Impact.HEAVY, 2000, () -> MONITOR.pmtuSec * 1000L, this::pmtuTick, PAUSED);
        interference = orchestrator.task("interference", Impact.HEAVY, 2500, () -> MONITOR.interferenceSec * 1000L, this::interferenceTick, PAUSED);
        upstream = orchestrator.task("upstream topology", Impact.HEAVY, 3000, () -> MONITOR.upstreamSec * 1000L, run -> discoverTick(run, false), PAUSED);
        dnsGuard = orchestrator.task("DNS security", Impact.HEAVY, 3500, () -> MONITOR.dnsSecuritySec * 1000L, null, PAUSED);
        // WFP, SESIONES ETW, DHCP CRUDO Y AUDITORIA DE PUENTE: UNA RONDA PERIODICA, NUNCA UN HILO QUE DUERME ENTRE RONDAS.
        // ARRANCA DESPUES DEL ESCALON DE LAS SONDAS PARA NO COINCIDIR CON EL PRIMER INVENTARIO
        deep = orchestrator.task("deep diagnosis", Impact.HEAVY, 4500, () -> DEEP.intervalSec * 1000L, this::deepTick, PAUSED);
        // LA FOTO SE PINTA SOLO SI LA INTERFAZ DE PRUEBAS NO CAMBIO DESDE QUE SE COMPUSO
        diagnosis.listen(snapshot -> {
            long epoch = Diagnostics.selectionEpoch();
            view.post(() -> Orchestrator.publish(epoch, () -> {
                if (closed || snapshot.revision() <= renderedRevision) return;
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

    public Orchestrator orchestrator() { return orchestrator; }
    public NetworkDiagnosis diagnosis() { return diagnosis; }
    public ConnectionEvents events() { return events; }
    public Ip gatewayV4() { return factsGatewayV4; }

    /** Primer arranque del diagnóstico continuo: arma las tareas escalonadas y lanza la traza inicial. */
    public void start() {
        if (closed || started) return;
        started = true;
        restartProbes();
        runTrace();
    }

    /** Arranca el diagnóstico profundo; corre en el proceso, que siempre está elevado. */
    public void startDeep() {
        if (SMOKE || closed || deepStarted) return;
        deepStarted = true;
        view.deepProgress("Ejecutando…");
        deep.restart();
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
        // UN RESOLVER BORRADO DEBE DESAPARECER TAMBIEN DEL MODELO: SI NO, SEGUIA SALIENDO EN EL REPORTE PARA SIEMPRE
        Set<Ip> live = new HashSet<>();
        for (Dns resolver: DNS.resolvers) live.addAll(resolver.servers());
        health.keySet().retainAll(live);
        if (started) restartProbes();
        if (deepChanged && deepStarted) deep.restart();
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
        lanMonitor = new LanMonitor();
        // ANTES DEL ARRANQUE SOLO SE INVALIDA: start ARMA LAS SONDAS Y LA TRAZA CON LA SELECCION YA FIJADA
        if (started) restartProbes();
        if (deepStarted) deep.restart();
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

    private synchronized void restartProbes() {
        if (closed) return;
        LanMonitor currentLan = lanMonitor;
        LOGGER.info(IT, "Monitoring configured: ping={} {} every={}ms timeout={}ms; gateway={}s; LAN={}ms; Internet={}s",
                PING.family, PING.host, PING.intervalMs, PING.timeoutMs, MONITOR.gatewaySec, MONITOR.lanMs, MONITOR.dualStackSec);
        restartPing();
        restartDns();
        adapters.restart();
        lan.restart(run -> lanTick(run, currentLan));
        systemEvents.restart();
        wifi.restart();
        hardware.restart();
        gateway.restart();
        eye.restart();
        identity.restart();
        wan.restart();
        discovery.restart();
        pmtu.restart();
        interference.restart();
        upstream.restart();
    }

    // (RE)ARRANCA EL MUESTREO PERIODICO CON EL INTERVALO ACTUAL Y LA VENTANA LIMPIA
    private void restartPing() {
        Ping selected = PING.copy();
        String override = pingOverride;
        if (override != null) {
            selected.host = override;
            Ip literal = Ip.parse(override);
            selected.family = literal != null && literal.v6() ? Family.IPv6 : Family.IPv4;
        }
        Deque<Double> samples = new ArrayDeque<>();
        // LA GENERACION Y EL ESTADO SE REEMPLAZAN JUNTOS: NINGUN ECO ANTERIOR PUEDE REPUBLICARSE.
        synchronized (ping) {
            int index = override == null ? -1 : pingInterface;
            String guid = pingGuid;
            pingConfig = selected;
            ping.restart(run -> samplePing(run, selected, samples, index, guid));
            lastPing = null;
            lastPingAt = 0;
            events.resetPing(System.currentTimeMillis());
            String target = selected.host + (index > 0 ? " · interfaz " + index : "");
            view.post(() -> { if (!closed) view.pingTarget(target, override != null); });
        }
    }

    private void samplePing(Run run, Ping config, Deque<Double> samples, int interfaceIndex, String guid) {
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
            ui(run, ui -> ui.ping(stats));
        });
    }

    // REPROGRAMA DNS E INVALIDA LOS RESULTADOS DE LA CONFIGURACION ANTERIOR.
    private void restartDns() {
        resolvers.values().forEach(Task::close);
        resolvers.clear();
        health.clear();
        synchronized (lastDnsAggregates) {
            lastDnsAggregates.clear();
            lastDnsAt.clear();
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
        lanMonitor.system4199(snapshot, conflicts, System.currentTimeMillis());
        lan.request();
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
            if (!path.equals(observedPath)) {
                observedPath = path;
                lastGatewayChecks = List.of();
                lastPmtu = null;
                lastPmtuLogKey = "";
                lastIdentity = null;
                lastUpstream = null;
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
    private void hardwareTick(Run run) {
        Adapter primary = AdapterFacts.capture().primary();
        List<NicHardware.NicDevice> devices = NicHardware.devices();
        WifiState known = lastWifi;
        WifiState radio = known == null ? Wifi.capture() : known;
        List<Iphlp.IfStats> before = Iphlp.ifStats();
        long sampled = System.nanoTime();
        orchestrator.after(LAN.nicSampleMs, () -> {
            if (!run.current()) return;
            List<Iphlp.IfStats> after = Iphlp.ifStats();
            SystemInfo.NicHealth health = SystemInfo.health(primary, devices, before, after,
                    (System.nanoTime() - sampled) / 1_000_000L);
            SystemInfo.Hardware sample = new SystemInfo.Hardware(health, radio);
            int year = Year.now().getValue();
            long at = System.currentTimeMillis();
            logHardware(sample);
            run.publish(() -> {
                SystemInfo.Hardware previous = lastHardware;
                lastHardware = new SystemInfo.Hardware(health, previous == null ? sample.wifi() : previous.wifi());
                lastHardwareAt = at;
                ui(run, ui -> ui.nic(health, devices, year, at));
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
        if (!started || tracing || orchestrator.exclusive()) {
            tracePending = true;
            return;
        }
        NexusConfig.Trace config = TRACE.copy();
        long generation = ++traceGeneration;
        tracePending = false;
        tracing = true;
        clearTrace();
        String host = config.host;
        view.trace(List.of(), false, "→ " + host + " · analizando…", false);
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
                        view.trace(snapshot, traceV4Mapped, "→ " + host + " · "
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
                        view.trace(List.of(), false, "→ " + host + " · la conexión cambió; reintentando…", false);
                    } else {
                        lastTraceLegs = List.copyOf(completed);
                        lastTrace = completed.isEmpty() ? List.of() : List.copyOf(completed.getLast().hops());
                        lastTraceAt = System.currentTimeMillis();
                        hotLegs = lastTraceLegs;
                        syncHotVisor();
                        view.trace(completed, traceV4Mapped, "→ " + host + " · "
                                + (completed.stream().allMatch(leg -> leg.hops().isEmpty()) ? "sin respuesta" : "traza completada"), true);
                    }
                });
                // EL INVENTARIO INICIAL NO INVALIDA UNA MEDICIÓN DE LA MISMA RED.
                TopologySource traceEpoch = topologySource;
                if (!changed && generation == traceGeneration && traceEpoch.key().equals(context))
                    feedTopology(completed.isEmpty() ? List.of() : completed.getLast().hops().stream()
                            .filter(Hop::ok).map(Hop::ip).toList(), config, generation, traceSource, traceEpoch);
            } catch (IOException | RuntimeException | LinkageError e) {
                LOGGER.warn(IT, "traceroute failed", e);
                view.post(() -> {
                    if (!closed && generation == traceGeneration) {
                        clearTrace();
                        view.trace(List.of(), false, "→ " + host + " · error: " + Text.dash(e.getMessage()), false);
                    }
                });
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                view.post(() -> {
                    if (!closed && generation == traceGeneration) {
                        clearTrace();
                        view.trace(List.of(), false, "→ " + host + " · interrumpida", false);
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
        boolean want = hotMode && !closed && !orchestrator.exclusive() && !targets.isEmpty();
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
                lastDeepDiagnosis, lastDeepDiagnosisAt, portScan, openPorts, portScanAt,
                events.log().entries(), diagnosis.snapshot(), settings);
    }

    // LA VISTA SOLO RECIBE RESULTADOS DE UNA RONDA AUN VIGENTE CUANDO SU HILO LOS EJECUTA
    private void ui(Run run, Consumer<View> update) {
        view.post(() -> run.publish(() -> { if (!closed) update.accept(view); }));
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
    }
}
