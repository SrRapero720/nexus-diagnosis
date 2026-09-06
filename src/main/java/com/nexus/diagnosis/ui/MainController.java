package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.net.*;
import com.nexus.diagnosis.nexus.ClientView;
import com.nexus.diagnosis.nexus.OrchestratorView;
import com.nexus.diagnosis.report.*;
import com.nexus.diagnosis.report.LiveTopology.TopoSeed;
import com.nexus.diagnosis.win.*;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.TextArea;
import javafx.scene.layout.*;
import javafx.stage.FileChooser;
import javafx.util.Duration;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import java.time.Year;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.config.Timing.*;
import static com.nexus.diagnosis.ui.Fluent.*;

// CONTROLADOR RAIZ: ARMA EL MARCO DE VENTANA, ALTERNA DASHBOARD/CONFIGURACION Y ORQUESTA LAS SONDAS DE RED EN HILOS DE
// FONDO SEGUN LOS AJUSTES EDITABLES, VOLCANDO CADA RESULTADO AL HILO DE JAVAFX.
public final class MainController {
    private static final Marker IT = MarkerManager.getMarker(MainController.class.getSimpleName());
    // OUI/PTR/NBNS SON MAS CAROS Y SOLO SE REPITEN CUANDO CADUCA SU IDENTIDAD.
    private static final long DEVICE_ENRICH_TTL_MS = 10 * 60_000L;
    private static final long GAUGE_SETTLE_TIMEOUT_MS = 2_000L;
    // ANCLAS SILENCIOSAS DE LA CADENA ASCENDENTE: REVELAN LOS PRIMEROS SALTOS DEL ISP POR FAMILIA (EL DESTINO NO IMPORTA)
    private static final String TOPO_V4_ANCHOR = "1.1.1.1";

    private final StackPane root = new StackPane();
    private final ConnectionEvents events = new ConnectionEvents();
    private final Timeline eventPulse = new Timeline();
    private EventLogView eventView;
    private Button eventsBtn;

    private volatile Settings settings = Settings.get();
    private volatile Settings pingSettings = settings;
    private String pingOverride;
    private final StackPane views = new StackPane();
    private final Region bar;
    private final DashboardView dashboard;
    private final Node dashNode;
    private Runnable configClose;
    private Node nexusNode;
    private Runnable nexusStop;
    // GATE DE PAUSA: MIENTRAS EL MODO NEXUS ESTA ACTIVO, LAS SONDAS PROGRAMADAS SE SALTAN
    private volatile boolean nexusMode;
    // CONTROL DEL DIAGNOSTICO PROFUNDO: BOTON CON ESCUDO UAC Y LINEA DE RESULTADO HONESTA
    private boolean deepStarted;
    private Label deepResult;

    // SONDAS: POOL PUNTUAL, POOL DE ENRIQUECIMIENTO Y UN PROGRAMADOR (HILOS DAEMON DE ThreadTool)
    private final ExecutorService pool = Executors.newFixedThreadPool(4, ThreadTool.daemon("nexus-probe"));
    // LAS COMPROBACIONES CORTAS NO ESPERAN DETRAS DEL INVENTARIO NI DE LA INSPECCION DNS/TLS.
    private final ExecutorService monitor = Executors.newFixedThreadPool(6, ThreadTool.daemon("nexus-monitor"));
    private final ExecutorService dnsPool = Executors.newFixedThreadPool(4, ThreadTool.daemon("nexus-dns"));
    // ENRIQUECIMIENTO DE DISPOSITIVOS (OUI + DNS INVERSO): APARTE PORQUE EL PTR PUEDE BLOQUEAR SEGUNDOS
    private final ExecutorService enrich = Executors.newFixedThreadPool(6, ThreadTool.daemon("nexus-enrich"));
    // DIAGNOSTICO PROFUNDO APARTE: RETIENE SU HILO HASTA ~68 s (PROMPT DEL UAC + reap) Y AHOGARIA EL POOL DE SONDAS
    private final ExecutorService deepPool = Executors.newSingleThreadExecutor(ThreadTool.daemon("nexus-deep"));
    private final ExecutorService driverPool = Executors.newSingleThreadExecutor(ThreadTool.daemon("nexus-driver"));
    private Future<?> driverInventory;
    private long driverGeneration;
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(ThreadTool.daemon("nexus-ping"));
    private final ProbeLoop pingLoop = new ProbeLoop("ping", scheduler, monitor);
    private final ProbeLoop eyeLoop = new ProbeLoop("IPv4/IPv6", scheduler, monitor);
    private final ProbeLoop multiWanLoop = new ProbeLoop("Multi-WAN", scheduler, pool);
    private final ProbeLoop lanLoop = new ProbeLoop("LAN", scheduler, monitor);
    private final ProbeLoop gatewayLoop = new ProbeLoop("gateway", scheduler, monitor);
    private final ProbeLoop adapterLoop = new ProbeLoop("adapters", scheduler, monitor);
    private final ProbeLoop wifiLoop = new ProbeLoop("Wi-Fi", scheduler, monitor);
    private final ProbeLoop discoveryLoop = new ProbeLoop("local inventory", scheduler, pool);
    private final ProbeLoop upstreamLoop = new ProbeLoop("upstream topology", scheduler, pool);
    private final ProbeLoop identityLoop = new ProbeLoop("public identity", scheduler, pool);
    private final ProbeLoop hardwareLoop = new ProbeLoop("NIC hardware", scheduler, pool);
    private final ProbeLoop interferenceLoop = new ProbeLoop("interference", scheduler, pool);
    private final ProbeLoop pmtuLoop = new ProbeLoop("path MTU", scheduler, pool);
    private final ProbeLoop dnsGuardLoop = new ProbeLoop("DNS security", scheduler, pool);
    private final Map<String, ProbeLoop> resolverLoops = new ConcurrentHashMap<>();
    private volatile ScheduledFuture<?> bandwidthTask;
    private volatile long traceGeneration;
    private volatile boolean tracePending;
    private volatile String observedPath = "";
    private final List<Traceroute.Hop> traceHops = new ArrayList<>();
    private volatile boolean traceV4Mapped;
    private volatile boolean tracing;
    private volatile boolean measuring;
    // GATE DE EXCLUSIVIDAD: MIENTRAS MIDE EL ANCHO DE BANDA, LAS DEMAS SONDAS SE SALTAN
    private volatile boolean bandwidthRunning;
    private volatile boolean started;
    private volatile boolean closed;
    private final Object topologyLock = new Object();
    private int topologyIfIndex = -1;
    // HECHOS PARA EL RESCAN Y LA DETECCION CGNAT (c): IP LOCAL, GATEWAY, ASN DE LA IP PUBLICA Y DEL PRIMER PUBLICO
    private volatile String factsLocalV4, factsLocalV6, factsLinkV6, factsGatewayV4, factsLocalMac;
    private volatile Asn publicAsn, egressAsn;
    // IDENTIDAD PUBLICA COMPLETA: LA IP PUBLICA Y EL ISP DE RDAP SON LO QUE PIDE UNA MESA DE SOPORTE
    private volatile IdentityProbe.Identity lastIdentity;
    private volatile int privateLevels;
    // ULTIMOS RESULTADOS DE PING, DNS Y ANCHO DE BANDA PARA LOS CONSUMIDORES SECUNDARIOS
    private volatile BufferbloatResult lastBloat;
    private volatile Eyeballs.Report lastEyeballs;
    private volatile Assessment lastDualStack;
    private volatile MultiWan.Result lastMultiWan;
    // ULTIMA FOTO DE HARDWARE; wifiTask REFRESCA LA RADIO INDEPENDIENTEMENTE DE LA RUTA PRIMARIA
    private volatile SystemInfo.Hardware lastHardware;
    // PATH MTU Y FOTO DE ADAPTADORES/RUTAS QUE CONSUME LA VISTA DE RUTA
    private volatile Pmtu.PathMtu lastPmtu;
    private volatile AdapterFacts.Snapshot lastAdapters;
    // MONITOR RODANTE DE LA LAN: CINCO INTERVALOS POR NIC + DAD/ARP; DHCP SE ACTUALIZA DESDE EL HELPER ELEVADO
    private volatile LanMonitor lanMonitor = new LanMonitor();
    // EVENTO SYSTEM/TCPIP 4199: LA INSTANCIA CONSERVA LA MARCA DE AGUA Y NUNCA IMPORTA HISTORIAL.
    private final Tcpip4199 tcpip4199 = new Tcpip4199();
    private volatile LanAnomalies lastLan;
    private volatile List<LanMonitor.GatewayCheck> lastGatewayChecks = List.of();
    // SELLOS DE MEDICION (epoch-ms) PARA EL REPORTE Y LA FRESCURA INTERNA DE CADA SONDA
    private volatile long lastBloatAt, lastEyeAt, lastMultiWanAt, lastPmtuAt, lastHardwareAt, lastAdaptersAt;
    // ULTIMA FOTO DE INTERFERENCIA: TLS, PROXY, SERVICIOS Y ETW SE LEEN DE UNA VEZ
    private volatile Interference lastInterference;
    // SELLO DE MEDICION DE LA INTERFERENCIA PARA EL REPORTE
    private volatile long lastInterferenceAt;
    // ULTIMO DIAGNOSTICO PROFUNDO: DATOS ELEVADOS O UN ESTADO HONESTO CUANDO NO SE MIDIO
    private volatile DeepDiagnosis.DeepResult lastDeepDiagnosis;
    // ULTIMA SALUD DNS POR RESOLVER Y CONTADOR DE CICLO DE LAS SONDAS CARAS
    private final Map<String, DnsHealth> health = new ConcurrentHashMap<>();
    private final Map<String, DnsAggregate> lastDnsAggregates = new ConcurrentHashMap<>();
    private final Map<String, Long> lastDnsAt = new ConcurrentHashMap<>();
    private final Map<String, Long> deviceEnrichedAt = new ConcurrentHashMap<>();
    // HANDOFFS DEL REPORTE: LAS SERIES VIVAS SE PUBLICAN COMO RECORDS INMUTABLES Y LA TOPOLOGIA SE RETIENE
    // EN EL MODELO; EL REPORTE LOS LEE SIN RASPAR LA UI NI TOCAR pingWindow/traceHops DESDE OTRO HILO
    private volatile PingStats lastPing;
    private volatile List<Traceroute.Hop> lastTrace;
    private volatile BandwidthResult lastBandwidth;
    private volatile long lastPingAt, lastTraceAt, lastBandwidthAt, lastIdentityAt, lastDeepDiagnosisAt;
    private final LiveTopology topology = new LiveTopology();
    private final PortScanner portScanner = new PortScanner();
    private volatile PortScanner.Handle activePortScan;
    private volatile PortScanner.Summary lastPortScan;
    private volatile List<Integer> lastOpenPorts = List.of();
    private volatile long lastPortScanAt;
    private volatile boolean configInFlight;
    private volatile List<TopologySubnet> scannedUpstreamSubnets = List.of();
    private volatile String factsHost;

    MainController() {
        events.configure(settings, false);
        root.getStyleClass().add("nx-app-bg");
        dashboard = new DashboardView();
        dashboard.setIpEditAction(this::openIpEditor);
        dashboard.setAdapterActions(nic -> openAdapterDriver(nic, true), nic -> openAdapterDriver(nic, false));
        dashboard.itf().setRootsAction(audit -> InterferenceView.showRoots(root, audit));
        dashboard.setDeviceActions(new DashboardView.DeviceActions() {
            @Override
            public void ping(DashboardView.DeviceRow device) {
                pingDevice(device);
            }

            @Override
            public void wake(DashboardView.DeviceRow device) {
                wakeDevice(device);
            }

            @Override
            public void scan(DashboardView.DeviceRow device) {
                scanDevice(device);
            }
        });
        dashNode = dashboard.node();
        views.getChildren().add(dashNode);

        // LA UI LLENA LA VENTANA DE BORDE A BORDE (SIN ISLA NI MARGEN)
        bar = titleBar();
        VBox frame = new VBox(bar, views);
        frame.getStyleClass().add("nx-window-frame");
        VBox.setVgrow(views, Priority.ALWAYS);
        root.getChildren().add(frame);
        eventPulse.getKeyFrames().add(new KeyFrame(Duration.millis(500), event -> {
            if (!bandwidthRunning && !nexusMode) events.log().settle(System.currentTimeMillis());
            if (eventView != null && eventView.showing())
                eventView.refresh(events.log(), bandwidthRunning || nexusMode);
        }));
        eventPulse.setCycleCount(Timeline.INDEFINITE);
        eventPulse.play();

        // EL PROGRESO PERMANECE JUNTO A LOS RESULTADOS DEL DIAGNOSTICO PROFUNDO.
        dashboard.itf().setDeepResult(deepResult);

        dashboard.setPingTarget(settings.pingHost);
        dashboard.setTraceTarget(settings.traceHost);
        dashboard.traceRefresh.setOnAction(e -> runTrace());
        dashboard.bwRefresh.setOnAction(e -> runBandwidth());

        // LA PRUEBA SATURA EL ENLACE CONTRA UN SERVIDOR PUBLICO AJENO: SOLO ARRANCA SOLA CON CONSENTIMIENTO Y FUERA
        // DEL INTERVALO MINIMO. SIN ELLO EL RESTO DEL DIAGNOSTICO EMPIEZA YA Y LA MEDICION ESPERA AL BOTON
        if (settings.bwAutoAllowed()) {
            runBandwidth();
        } else {
            dashboard.updateBandwidth(0, false, "EN ESPERA", "", bwWaitingSub());
            onBandwidthDone();
        }

        // ATAJO DE VERIFICACION / SOPORTE
        String requestedView = System.getenv("NEXUS_VIEW");
        if ("config".equalsIgnoreCase(requestedView)) openConfig();
        else if ("nexus-orchestrator".equalsIgnoreCase(requestedView)) openNexus(true);
        else if ("nexus-client".equalsIgnoreCase(requestedView)) openNexus(false);
        else if ("events".equalsIgnoreCase(requestedView)) openEvents();

        LOGGER.info(IT, "Dashboard UI built");
    }

    StackPane node() {
        return root;
    }

    void close() {
        if (closed) return;
        closed = true;
        eventPulse.stop();
        Runnable stop = nexusStop;
        nexusStop = null;
        if (stop != null) stop.run();
        for (ProbeLoop loop: List.of(pingLoop, eyeLoop, multiWanLoop, lanLoop, gatewayLoop, adapterLoop, wifiLoop,
                discoveryLoop, upstreamLoop, identityLoop, hardwareLoop, interferenceLoop, pmtuLoop, dnsGuardLoop))
            loop.close();
        resolverLoops.values().forEach(ProbeLoop::close);
        scheduler.shutdownNow();
        PortScanner.Handle scan = activePortScan;
        if (scan != null) scan.cancel();
        portScanner.close();
        pool.shutdownNow();
        monitor.shutdownNow();
        dnsPool.shutdownNow();
        enrich.shutdownNow();
        deepPool.shutdownNow();
        driverGeneration++;
        driverPool.shutdownNow();
    }

    // REUNE LOS HANDOFFS Y DELEGA EN EL COLECTOR; NO SONDEA NI TOCA NODOS FX.
    // LA EXPORTACION DEBE INVOCARLO FUERA DEL HILO FX
    DiagnosisReport buildReport() {
        Settings reportSettings;
        PingStats ping;
        long pingAt;
        synchronized (pingLoop) {
            reportSettings = settings.copy();
            reportSettings.pingHost = pingSettings.pingHost;
            reportSettings.pingFamily = pingSettings.pingFamily;
            ping = lastPing;
            pingAt = lastPingAt;
        }
        Map<String, DnsAggregate> dnsAggregates;
        Map<String, Long> dnsAt;
        synchronized (lastDnsAggregates) {
            dnsAggregates = Map.copyOf(lastDnsAggregates);
            dnsAt = Map.copyOf(lastDnsAt);
        }
        MultiWan.Result multiWan;
        long multiWanAt;
        synchronized (multiWanLoop) {
            multiWan = lastMultiWan;
            multiWanAt = lastMultiWanAt;
        }
        PortScanner.Summary portScan;
        List<Integer> openPorts;
        long portScanAt;
        synchronized (portScanner) {
            portScan = lastPortScan;
            openPorts = List.copyOf(lastOpenPorts);
            portScanAt = lastPortScanAt;
        }
        ReportInput in = new ReportInput(System.currentTimeMillis(), factsHost, lastIdentity, publicAsn, egressAsn,
                privateLevels, factsLocalV4, factsGatewayV4, lastIdentityAt, multiWan, multiWanAt,
                lastAdapters, lastAdaptersAt,
                lastPmtu, lastPmtuAt, lastBloat, lastBloatAt, lastEyeballs, lastDualStack, lastEyeAt, ping,
                pingAt, lastTrace, lastTraceAt, lastBandwidth, lastBandwidthAt, lastHardware, lastHardwareAt,
                lastLan, dnsAggregates, dnsAt, List.copyOf(health.values()), lastInterference, lastInterferenceAt,
                lastDeepDiagnosis, lastDeepDiagnosisAt, portScan, openPorts, portScanAt,
                events.log().entries(), topology, reportSettings);
        return ReportCollector.collect(in);
    }

    // EXPORTA EL REPORTE A PDF: EL DIALOGO DE GUARDADO VA EN EL HILO FX Y LA GENERACION/ESCRITURA EN EL POOL DE SONDAS
    private void exportReport(Button btn) {
        FileChooser fc = new FileChooser();
        fc.setTitle("Guardar reporte en PDF");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("PDF", "*.pdf"));
        fc.setInitialFileName(PdfReportRenderer.suggestedName(System.currentTimeMillis()));
        File documents = UserFolders.documents();
        if (documents != null) fc.setInitialDirectory(documents);
        File target = fc.showSaveDialog(root.getScene().getWindow());
        if (target == null) return;
        // MISMO CUIDADO QUE EN runBandwidth: FOCO FUERA DEL BOTON ANTES DE DESHABILITARLO
        root.requestFocus();
        btn.setDisable(true);
        pool.submit(() -> {
            try {
                byte[] pdf = new PdfReportRenderer().render(buildReport());
                Files.write(target.toPath(), pdf);
                LOGGER.info(IT, "PDF report written to {} ({} bytes)", target, pdf.length);
            } catch (Throwable e) {
                // Throwable Y NO SOLO EXCEPTION: submit(Runnable) TRAGA LO QUE ESCAPE Y EL FALLO SERIA INVISIBLE
                LOGGER.warn(IT, "PDF report export failed", e);
            } finally {
                Platform.runLater(() -> btn.setDisable(false));
            }
        });
    }

    private Region titleBar() {
        deepResult = styled("", "nx-sub");

        Button nexusBtn = iconButton(nexusLogo(), "Modo Nexus", this::chooseNexusRole);
        nexusBtn.setId("nexus-mode-button");
        eventsBtn = iconButton(I_STREAM, "Registro de eventos", this::openEvents);
        eventsBtn.setId("event-log-button");
        Button configBtn = iconButton(I_SETTING, "Configuración", this::openConfig);
        configBtn.setId("config-button");
        Node generalState = dashboard.overviewNode();
        HBox header = toolbar(generalState, nexusBtn, eventsBtn, configBtn);
        header.widthProperty().addListener((observable, oldWidth, newWidth) ->
                dashboard.setOverviewCompact(newWidth.doubleValue() < 800));
        return header;
    }

    private void openEvents() {
        if (eventView != null && eventView.showing()) return;
        eventView = new EventLogView(root, this::exportReport);
        eventView.refresh(events.log(), bandwidthRunning || nexusMode);
    }

    // CONFIG SE CONSTRUYE FRESCA EN CADA APERTURA PARA QUE CANCELAR DESCARTE LOS CAMBIOS SIN GUARDAR
    private void openConfig() {
        if (configClose != null) return;
        ConfigView config = new ConfigView(settings, this::closeConfig, this::saveConfig, this::openIpEditor);
        configClose = popup(root, config.node(), 1100, 780, () -> configClose = null);
        config.node().getParent().setId("config-overlay");
    }

    private void closeConfig() {
        if (configClose != null) configClose.run();
    }

    // SELECTOR DE ROL: UN OVERLAY CON DOS OPCIONES (ORQUESTADOR / CLIENTE) SOBRE LA RAIZ
    private void chooseNexusRole() {
        if (nexusMode) return;
        Button orch = new Button("Orquestador");
        orch.setGraphic(icon(I_NETWORK, 18, TEXT));
        orch.getStyleClass().addAll("nx-btn", "nx-btn-accent");
        Button cli = new Button("Cliente");
        cli.setGraphic(icon(I_GLOBE, 18, TEXT));
        cli.getStyleClass().add("nx-btn");
        Button cancel = new Button("Cancelar");
        cancel.getStyleClass().add("nx-btn");
        HBox actions = new HBox(10, orch, cli);
        actions.setAlignment(Pos.CENTER);
        VBox cardBox = dialogPanel(I_NETWORK, "Modo Nexus", "¿Este equipo reparte la configuración o la recibe?",
                new VBox(actions), cancel);
        Runnable dismiss = popup(root, cardBox, 460, 230, () -> {});
        orch.setOnAction(e -> {
            dismiss.run();
            openNexus(true);
        });
        cli.setOnAction(e -> {
            dismiss.run();
            openNexus(false);
        });
        cancel.setOnAction(e -> dismiss.run());
        orch.requestFocus();
    }

    // NEXUS SE CONSTRUYE FRESCO EN CADA APERTURA; PAUSA EL DIAGNOSTICO Y OCULTA EL DASHBOARD Y LA BARRA DE TITULO
    // (MODO AUTORITARIO: SIN REPORTE, CONFIG NI SEGUNDA CABECERA MIENTRAS DURA)
    private void openNexus(boolean orchestrator) {
        Node created;
        Runnable stop;
        try {
            if (orchestrator) {
                OrchestratorView view = new OrchestratorView(this::closeNexus);
                created = view.node();
                stop = view::close;
            } else {
                ClientView view = new ClientView(this::closeNexus);
                created = view.node();
                stop = view::close;
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "Nexus view could not start", e);
            return;
        }
        closeConfig();
        if (nexusNode != null) views.getChildren().remove(nexusNode);
        nexusStop = stop;
        nexusNode = created;
        nexusMode = true;
        views.getChildren().add(nexusNode);
        dashNode.setVisible(false);
        dashNode.setManaged(false);
        bar.setVisible(false);
        bar.setManaged(false);
    }

    // LIBERA EL SERVIDOR/FARO O LA SESION, REANUDA EL DIAGNOSTICO Y VUELVE AL DASHBOARD
    private void closeNexus() {
        Runnable stop = nexusStop;
        nexusStop = null;
        if (stop != null) stop.run();
        if (nexusNode != null) {
            views.getChildren().remove(nexusNode);
            nexusNode = null;
        }
        nexusMode = false;
        dashNode.setVisible(true);
        dashNode.setManaged(true);
        bar.setVisible(true);
        bar.setManaged(true);
    }

    // ConfigView YA VOLCO LOS CAMPOS A settings; AQUI SE PERSISTE Y SE APLICA EN CALIENTE
    private void saveConfig(Settings draft) {
        Settings previous = settings;
        if (!Settings.persistAndInstall(draft)) {
            message(root, I_SETTING, State.BAD, "Configuración", "No se pudo guardar connection.properties. Los cambios no se aplicaron.");
            return;
        }
        settings = draft;
        if (!previous.pingHost.equals(draft.pingHost) || !previous.pingFamily.equals(draft.pingFamily))
            pingOverride = null;
        events.configure(draft, true);
        deviceEnrichedAt.clear();
        SystemInfo.invalidateNames();
        LanName.invalidate();
        Topology.invalidateNames();
        if (previous.timing(LAN_INTERVAL) != draft.timing(LAN_INTERVAL)
                || previous.timing(CONFLICT_RETENTION) != draft.timing(CONFLICT_RETENTION)) {
            lanMonitor = new LanMonitor();
            if (lastDeepDiagnosis != null) lanMonitor.updateDhcp(lastDeepDiagnosis.dhcp());
        }
        traceGeneration++;
        tracePending = true;
        lastPmtu = null;
        dashboard.path().updatePmtu(null, 0, 0, "", 0);
        dashboard.setTraceTarget(settings.traceHost);
        dashboard.setResolvers(settings.resolvers);
        // UN RESOLVER BORRADO DEBE DESAPARECER TAMBIEN DEL MODELO: SI NO, SEGUIA SALIENDO EN EL REPORTE PARA SIEMPRE
        Set<String> live = new HashSet<>();
        for (Settings.Resolver r: settings.resolvers) live.add(r.ip());
        health.keySet().retainAll(live);
        if (started) restartProbes();
        runTrace();
        closeConfig();
    }

    // EL POPUP SOLO RECOLECTA DATOS; CAPTURA Y PRIVACIDAD SE LEEN FUERA DE FX ANTES DE MOSTRARLO.
    private void openIpEditor() {
        openIpEditor(null);
    }

    // EL INVENTARIO DEL DRIVER ES INDEPENDIENTE DE LAS SONDAS; CANCELAR DESCARTA SU RESPUESTA TARDIA.
    private void openAdapterDriver(AdapterFacts.Nic nic, boolean edit) {
        if (closed) return;
        if (configInFlight || edit && bandwidthRunning) {
            message(root, edit ? I_SETTING : I_STREAM, State.AMBER, "Adaptador",
                    configInFlight ? "Ya existe una edición o consulta de red en curso."
                            : "Espera a que termine la medición de ancho de banda.");
            return;
        }
        NetConfig.Target target = new NetConfig.Target(nic.ifIndex() > 0 ? nic.ifIndex() : nic.ipv6IfIndex(), nic.guid());
        if (!NetConfig.validTarget(target)) {
            message(root, edit ? I_SETTING : I_STREAM, State.NEUTRAL, "Adaptador", "Windows no proporcionó una identidad válida para consultar este adaptador.");
            return;
        }
        configInFlight = true;
        long generation = ++driverGeneration;
        Button cancel = button("Cancelar", null, false);
        Label pending = styled("Leyendo las propiedades y los valores publicados por Windows…", "nx-sub");
        pending.setWrapText(true);
        ProgressBar progress = new ProgressBar();
        progress.setMaxWidth(Double.MAX_VALUE);
        VBox body = new VBox(12, pending, progress);
        VBox panel = dialogPanel(edit ? I_SETTING : I_STREAM, edit ? "Ajustes del adaptador" : "Informe del adaptador",
                nic.friendly(), body, cancel);
        panel.setId("adapter-driver-loading");
        Runnable dismiss = popup(root, panel, 560, 240, () -> {
            if (driverGeneration != generation) return;
            driverGeneration++;
            configInFlight = false;
            Future<?> inventory = driverInventory;
            if (inventory != null) inventory.cancel(true);
        });
        cancel.setOnAction(event -> dismiss.run());
        driverInventory = driverPool.submit(() -> {
            AdapterDriver.Snapshot captured = AdapterDriver.capture(target);
            AdapterDriver.Snapshot snapshot = captured.name().isBlank()
                    ? new AdapterDriver.Snapshot(captured.target(), captured.deviceId(), nic.friendly(), captured.capturedAt(),
                    captured.settings(), captured.values(), captured.notes()) : captured;
            Platform.runLater(() -> {
                if (closed || generation != driverGeneration) return;
                dismiss.run();
                if (nexusMode) return;
                configInFlight = true;
                if (edit) AdapterDriverDialog.settings(root, snapshot, selected -> {
                    configInFlight = true;
                    applyAdapterDriver(snapshot, selected);
                }, () -> configInFlight = false);
                else AdapterDriverDialog.report(root, snapshot, () -> configInFlight = false);
            });
        });
    }

    private void applyAdapterDriver(AdapterDriver.Snapshot snapshot, AdapterDriver.Edit edit) {
        if (closed) return;
        String problem = AdapterDriver.validate(edit, snapshot);
        if (!problem.isEmpty()) {
            configInFlight = false;
            message(root, I_SETTING, State.BAD, "Ajustes del adaptador", problem);
            return;
        }
        byte[] request;
        try {
            request = AdapterDriver.encode(edit);
        } catch (IllegalArgumentException e) {
            configInFlight = false;
            message(root, I_SETTING, State.BAD, "Ajustes del adaptador", "El lote de ajustes no es válido: " + e.getMessage());
            return;
        }
        Runnable progress = message(root, I_SETTING, State.NEUTRAL, "Ajustes del adaptador",
                edit.restart() ? "Aplicando ajustes y reiniciando el adaptador. La conexión se interrumpirá temporalmente."
                        : "Guardando ajustes. Los cambios que lo necesiten quedarán pendientes de reiniciar el adaptador.");
        driverPool.submit(() -> {
            AdapterDriver.Result result;
            try {
                if (Privilege.elevated()) result = AdapterDriver.apply(edit);
                else {
                    Elevated.Session<AdapterDriver.Result> session = Elevated.run(true,
                            peer -> exchangeAdapterSettings(peer, request));
                    result = switch (session.outcome()) {
                        case OK -> session.value();
                        case DECLINED -> new AdapterDriver.Result(false, false, false, "Se canceló la solicitud de permisos; no se aplicaron cambios.");
                        case UNAVAILABLE_IN_DEV -> new AdapterDriver.Result(false, false, false, "La elevación no está disponible.");
                        case FAILED -> new AdapterDriver.Result(false, false, false, "No se pudo iniciar el proceso con permisos de administrador (" + session.code() + ").");
                    };
                }
            } catch (RuntimeException | LinkageError e) {
                LOGGER.error(IT, "adapter settings failed", e);
                result = new AdapterDriver.Result(false, false, true,
                        "No se pudo confirmar el resultado. Consulta el informe del adaptador. " + Text.dash(e.getMessage()));
            }
            AdapterDriver.Result finished = result;
            Platform.runLater(() -> {
                configInFlight = false;
                if (closed) return;
                progress.run();
                message(root, I_SETTING, finished.applied() ? State.GOOD : finished.reverted() ? State.AMBER : State.BAD,
                        "Ajustes del adaptador", finished.reason());
                adapterLoop.request();
                hardwareLoop.request();
                identityLoop.request();
                wifiLoop.request();
            });
        });
    }

    static AdapterDriver.Result exchangeAdapterSettings(HelperProtocol.Channel peer, byte[] request) {
        try {
            HelperProtocol.writeRequest(peer, HelperProtocol.Op.SET_ADAPTER_SETTINGS, request);
            HelperProtocol.Response response = HelperProtocol.readResponse(peer);
            if (response != null && (response.status() == HelperProtocol.Status.OK || response.status() == HelperProtocol.Status.ERROR)) {
                AdapterDriver.Result result = AdapterDriver.decodeResult(response.payload());
                if (result != null && result.applied() == (response.status() == HelperProtocol.Status.OK)) return result;
            }
            String reason = response != null && response.status() == HelperProtocol.Status.BAD_REQUEST
                    ? new String(response.payload(), StandardCharsets.UTF_8) : "El proceso elevado no confirmó el resultado; consulta el informe.";
            return new AdapterDriver.Result(false, false, true, reason);
        } catch (IOException e) {
            return new AdapterDriver.Result(false, false, true, "Se perdió la comunicación con el proceso elevado; consulta el informe. " + Text.dash(e.getMessage()));
        }
    }

    private void openIpEditor(AdapterFacts.Nic requested) {
        if (bandwidthRunning || configInFlight) {
            message(root, I_EDIT, State.AMBER, "Configuración de red",
                    bandwidthRunning ? "Espera a que termine la medición de ancho de banda."
                            : "Ya existe una edición o transacción de red en curso.");
            return;
        }
        configInFlight = true;
        Runnable configOwner = configClose;
        pool.submit(() -> {
            AdapterFacts.Snapshot snapshot = AdapterFacts.capture();
            AdapterFacts.Nic selected = snapshot == null || requested != null ? null : snapshot.primary();
            if (snapshot != null && requested != null) {
                for (AdapterFacts.Nic nic: snapshot.nics()) {
                    if (nic.ifIndex() == requested.ifIndex() && nic.guid().equalsIgnoreCase(requested.guid())) {
                        selected = nic;
                        break;
                    }
                }
            }
            AdapterFacts.Nic target = selected;
            NetConfig.TemporaryAddressState privacy = NetConfig.temporaryAddressState();
            Platform.runLater(() -> {
                // UNA CAPTURA TARDIA NO REABRE EL EDITOR TRAS CERRAR O SUSTITUIR SU DIALOGO.
                if (closed || configClose != configOwner || nexusMode) {
                    configInFlight = false;
                    return;
                }
                if (target == null) {
                    configInFlight = false;
                    message(root, I_EDIT, State.AMBER, "Configuración de red",
                            "El adaptador ya no está disponible o Windows cambió su identidad.");
                    return;
                }
                IpConfigDialog.show(root, target, privacy, request -> {
                    configInFlight = true;
                    applyIpConfiguration(target, request);
                }, () -> configInFlight = false);
            });
        });
    }

    private void applyIpConfiguration(AdapterFacts.Nic nic, IpConfigDialog.Request request) {
        NetConfig.Target target = new NetConfig.Target(nic.ifIndex(), nic.guid());
        List<NetConfig.Apply> plan = new ArrayList<>();
        if (request.ipv4Changed()) plan.add(request.dhcpV4() ? NetConfig.dhcpIpv4(target)
                : NetConfig.staticIpv4(target, request.ipv4(), request.gatewayV4(), request.ipv4Prefix()));
        if (request.dnsChanged()) plan.add(NetConfig.dnsServers(target,
                request.dnsAutomatic() ? List.of() : request.dns()));
        if (request.gatewayV6Changed())
            plan.add(NetConfig.ipv6Gateway(target, request.gatewayV6(), request.gatewayV6Metric()));
        if (request.addStableV6()) plan.add(NetConfig.manualIpv6(target, request.observedV6(),
                request.ipv6Prefix(), request.ipv6Suffix()));
        if (request.privacyChanged()) plan.add(NetConfig.temporaryAddresses(target, request.temporaryAddresses()));
        if (plan.isEmpty()) {
            configInFlight = false;
            message(root, I_EDIT, State.NEUTRAL, "Configuración de red", "No hay cambios que aplicar.");
            return;
        }
        if (plan.stream().anyMatch(java.util.Objects::isNull)) {
            configInFlight = false;
            message(root, I_EDIT, State.BAD, "Configuración de red",
                    "La solicitud no superó la validación local; no se pidió elevación.");
            return;
        }
        Runnable progressDialog = message(root, I_EDIT, State.AMBER, "Configuración de red",
                "Windows solicitará elevación. Nexus revertirá los cambios si la dirección, puerta de enlace o DNS no reaparecen en 20 segundos.");
        pool.submit(() -> {
            try {
                CountDownLatch rehomed = new CountDownLatch(1);
                NetConfig.BatchResult result = NetConfig.applyViaHelper(plan,
                        () -> ThreadTool.sweep().submit(() -> {
                            if (waitForNetwork(target, request)) rehomed.countDown();
                        }), rehomed);
                SystemInfo.Facts facts = SystemInfo.facts();
                synchronized (topologyLock) {
                    refreshTopologyFacts(facts);
                }
                AdapterFacts.Snapshot adapters = AdapterFacts.capture();
                lastAdapters = adapters;
                long adaptersAt = System.currentTimeMillis();
                lastAdaptersAt = adaptersAt;
                Platform.runLater(() -> {
                    if (adapters != null) dashboard.path().updateRoutes(adapters, Iphlp.ifStats(), adaptersAt);
                    progressDialog.run();
                    message(root, I_EDIT, result.committed() ? State.NEUTRAL : State.BAD,
                            "Configuración de red", result.committed()
                                    ? "Configuración aplicada y conectividad revalidada."
                                    : result.reverted() ? "La validación falló y Nexus restauró la configuración anterior."
                                      : "No se aplicó la configuración: " + Text.dash(result.reason()));
                });
            } finally {
                configInFlight = false;
            }
        });
    }

    // RE-HOME: DIRECCIONES PREFERRED, GATEWAY ARP Y DNS VISIBLES; SIN ESTO EL HELPER EJECUTA ROLLBACK.
    private boolean waitForNetwork(NetConfig.Target target, IpConfigDialog.Request request) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(16);
        String stableV6 = request.addStableV6()
                ? NetConfig.combineIpv6Suffix(request.observedV6(), request.ipv6Prefix(), request.ipv6Suffix()) : "";
        while (System.nanoTime() < deadline && !Thread.currentThread().isInterrupted()) {
            AdapterFacts.Nic current = null;
            AdapterFacts.Snapshot snapshot = AdapterFacts.capture();
            if (snapshot != null) for (AdapterFacts.Nic nic : snapshot.nics())
                if (target.ifGuid().equalsIgnoreCase(nic.guid())) {
                    current = nic;
                    break;
                }
            if (current != null && networkMatches(current, request, stableV6)) {
                String gatewayIp = !request.ipv4Changed() ? ""
                        : request.dhcpV4() ? current.gatewayV4() : request.gatewayV4();
                Iphlp.NeighborResolution gateway = gatewayIp == null || gatewayIp.isBlank() ? null
                        : Iphlp.resolveNeighbor(current.ifIndex(), gatewayIp);
                boolean gatewayReady = gateway == null || gateway.mac() != null && !gateway.mac().isBlank();
                Iphlp.NeighborResolution gatewayV6 = !request.gatewayV6Changed() ? null
                        : Iphlp.resolveNeighbor(ipv6IfIndex(target.ifGuid(), current.ifIndex()), request.gatewayV6());
                boolean gatewayV6Ready = gatewayV6 == null
                        || gatewayV6.mac() != null && !gatewayV6.mac().isBlank();
                if (gatewayReady && gatewayV6Ready) return true;
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return false;
    }

    private static boolean networkMatches(AdapterFacts.Nic nic, IpConfigDialog.Request request, String stableV6) {
        if (request.ipv4Changed()) {
            if (request.dhcpV4()) {
                if (!nic.dhcpV4Enabled() || nic.gatewayV4() == null || nic.gatewayV4().isBlank()
                        || nic.unicastV4().stream().noneMatch(address -> address.dadState() == 4
                        && !address.ip().startsWith("169.254."))) return false;
            } else if (nic.unicastV4().stream().noneMatch(address -> request.ipv4().equals(address.ip())
                    && address.prefix() == request.ipv4Prefix() && address.dadState() == 4)
                    || !request.gatewayV4().equals(nic.gatewayV4())) return false;
        }
        if (request.addStableV6() && nic.unicastV6().stream().noneMatch(address -> IpTools.sameIp(stableV6, address.ip())
                && address.prefix() == request.ipv6Prefix() && address.dadState() == 4)) return false;
        if (request.gatewayV6Changed() && !IpTools.sameIp(request.gatewayV6(), nic.gatewayV6())) return false;
        if (request.dnsChanged()) {
            List<String> active = new ArrayList<>(nic.dnsV4());
            active.addAll(nic.dnsV6());
            if (request.dnsAutomatic()) {
                return !active.isEmpty();
            } else return request.dns().stream().allMatch(server ->
                    active.stream().anyMatch(address -> IpTools.sameIp(server, address)));
        }
        return true;
    }

    private static int ipv6IfIndex(String guid, int fallback) {
        for (IphlpAdapter adapter: Iphlp.adapters())
            if (guid.equalsIgnoreCase(adapter.guid()) && adapter.ipv6IfIndex() > 0) return adapter.ipv6IfIndex();
        return fallback;
    }

    private void pingDevice(DashboardView.DeviceRow device) {
        if (IpTools.v4Int(device.ipv4()) < 0) return;
        pingOverride = device.ipv4();
        restartPing(settings);
        dashboard.showPing();
    }

    private void wakeDevice(DashboardView.DeviceRow device) {
        IphlpUnicast local = localNetworkFor(device.ipv4());
        if (local == null) {
            message(root, I_POWER, State.AMBER, "Wake-on-LAN",
                    "El dispositivo no pertenece a una red privada directamente conectada.");
            return;
        }
        pool.submit(() -> {
            LanActions.WakeResult result = LanActions.wakeOnLan(device.mac(), local.ip(), local.prefix());
            Platform.runLater(() -> message(root, I_POWER, result.sent() ? State.NEUTRAL : State.BAD,
                    "Wake-on-LAN · " + device.name(), result.reason()
                            + (result.broadcast().isBlank() ? "" : " · " + result.broadcast() + ":9")));
        });
    }

    private void scanDevice(DashboardView.DeviceRow device) {
        if (activePortScan != null && !activePortScan.completion().isDone()) {
            message(root, I_PORTS, State.AMBER, "Escaneo de puertos", "Ya existe un escaneo activo.");
            return;
        }
        List<PortScanner.Network> networks = onLinkNetworks();
        PortScanner.Scope scope = new PortScanner.Scope(List.of(), networks);
        String invalid = PortScanner.validate(device.ipv4(), scope, PortScanner.MIN_PORT, PortScanner.MAX_PORT);
        if (invalid != null) {
            message(root, I_PORTS, State.AMBER, "Escaneo de puertos", invalid);
            return;
        }
        Label detail = styled("El escaneo puede tardar varios minutos. Solo se probará este dispositivo del enlace local y podrás cancelarlo.", "nx-sub");
        detail.setWrapText(true);
        Button scan = button("Escanear", I_PORTS, true);
        Button cancel = button("Cancelar", null, false);
        VBox panel = dialogPanel(I_PORTS, "Escanear 65,535 puertos", device.name() + " · " + device.ipv4(),
                new VBox(detail), cancel, scan);
        panel.setId("port-scan-confirmation");
        Runnable dismiss = popup(root, panel, 600, 250, () -> {});
        cancel.setOnAction(event -> dismiss.run());
        scan.setOnAction(event -> {
            dismiss.run();
            showPortScan(device, new PortScanner.Scope(List.of(), onLinkNetworks()));
        });
        cancel.requestFocus();
    }

    private void showPortScan(DashboardView.DeviceRow device, PortScanner.Scope scope) {
        String invalid = PortScanner.validate(device.ipv4(), scope, PortScanner.MIN_PORT, PortScanner.MAX_PORT);
        if (invalid != null) {
            message(root, I_PORTS, State.AMBER, "Escaneo de puertos", invalid);
            return;
        }
        Label progressText = styled("Iniciando…", "nx-sub");
        ProgressBar progress = new ProgressBar(0);
        progress.setMaxWidth(Double.MAX_VALUE);
        TextArea openPorts = new TextArea();
        openPorts.setId("port-scan-results");
        openPorts.setEditable(false);
        openPorts.setWrapText(true);
        openPorts.setPromptText("Los puertos abiertos aparecerán aquí");
        openPorts.setPrefRowCount(10);
        VBox.setVgrow(openPorts, Priority.ALWAYS);
        VBox body = new VBox(10, progressText, progress, openPorts);
        Button cancel = button("Cancelar", null, false);
        VBox panel = dialogPanel(I_PORTS, "Puertos · " + device.name(), device.ipv4() + " · TCP 1–65535", body, cancel);
        panel.setId("port-scan-popup");

        synchronized (portScanner) {
            lastPortScan = null;
            lastOpenPorts = List.of();
            lastPortScanAt = 0;
        }
        AtomicInteger finished = new AtomicInteger();
        List<Integer> found = Collections.synchronizedList(new ArrayList<>());
        PortScanner.Handle handle = portScanner.scan(device.ipv4(), scope, PortScanner.MIN_PORT,
                PortScanner.MAX_PORT, settings.timing(PORT_TIMEOUT), result -> {
                    int done = finished.incrementAndGet();
                    if (result.status() == PortScanner.Status.OPEN) found.add(result.port());
                    if (done % 256 == 0) Platform.runLater(() -> {
                        if (panel.getScene() == null || progress.getProgress() >= 1) return;
                        int tested = finished.get();
                        progress.setProgress(Math.min(1, tested / (double) PortScanner.MAX_PORT));
                        progressText.setText(tested + " / " + PortScanner.MAX_PORT + " puertos probados");
                        List<Integer> open;
                        synchronized (found) {
                            open = new ArrayList<>(found);
                        }
                        if (!open.isEmpty()) openPorts.setText(open.stream().sorted().map(String::valueOf)
                                .reduce((first, next) -> first + ", " + next).orElse(""));
                    });
                });
        activePortScan = handle;
        Runnable dismiss = popup(root, panel, 640, 500, () -> {
            if (!handle.completion().isDone()) handle.cancel();
        });
        cancel.setOnAction(event -> dismiss.run());
        cancel.requestFocus();
        handle.completion().whenComplete((summary, failure) -> {
            if (failure == null && summary != null) {
                List<Integer> open;
                synchronized (found) {
                    open = found.stream().sorted().toList();
                }
                synchronized (portScanner) {
                    lastPortScan = summary;
                    lastOpenPorts = List.copyOf(open);
                    lastPortScanAt = System.currentTimeMillis();
                }
            }
            Platform.runLater(() -> {
                if (activePortScan == handle) activePortScan = null;
                if (panel.getScene() == null) return;
                progress.setProgress(1);
                if (failure != null) {
                    progressText.setText("Escaneo fallido: " + failure.getMessage());
                } else {
                    progressText.setText(summary.cancelled() ? "Cancelado · " + summary.tested() + " probados"
                            : "Completado · " + summary.open() + " abiertos · " + summary.tested() + " probados");
                }
                List<Integer> open;
                synchronized (found) {
                    open = new ArrayList<>(found);
                }
                openPorts.setText(open.stream().sorted().map(String::valueOf)
                        .reduce((first, next) -> first + ", " + next).orElse("Sin puertos abiertos"));
                cancel.setText("Cerrar");
            });
        });
    }

    private IphlpUnicast localNetworkFor(String target) {
        AdapterFacts.Snapshot snapshot = lastAdapters;
        if (snapshot == null) snapshot = AdapterFacts.capture();
        long candidate = IpTools.v4Int(target);
        if (candidate < 0 || snapshot == null) return null;
        for (AdapterFacts.Nic nic: snapshot.nics()) {
            if (!nic.up() || nic.category() != AdapterFacts.Category.ETHERNET
                    && nic.category() != AdapterFacts.Category.WIFI) continue;
            for (IphlpUnicast address: nic.unicastV4()) {
                long local = IpTools.v4Int(address.ip()), mask = IpTools.maskOf(address.prefix());
                if (local >= 0 && address.prefix() > 0 && address.prefix() < 31
                        && (candidate & mask) == (local & mask)) return address;
            }
        }
        return null;
    }

    private List<PortScanner.Network> onLinkNetworks() {
        AdapterFacts.Snapshot snapshot = lastAdapters;
        if (snapshot == null) snapshot = AdapterFacts.capture();
        List<PortScanner.Network> networks = new ArrayList<>();
        if (snapshot == null) return networks;
        for (AdapterFacts.Nic nic: snapshot.nics()) {
            if (!nic.up() || nic.category() != AdapterFacts.Category.ETHERNET
                    && nic.category() != AdapterFacts.Category.WIFI) continue;
            for (IphlpUnicast address: nic.unicastV4())
                if (IpTools.isPrivate(address.ip()) && !IpTools.isCgnat(address.ip()))
                    networks.add(new PortScanner.Network(address.ip(), address.prefix()));
        }
        return List.copyOf(networks);
    }

    // ===================== ORQUESTACION DE SONDAS =====================

    private void startProbes() {
        restartProbes();
    }

    private synchronized void restartProbes() {
        if (closed) return;
        Settings config = settings;
        LanMonitor currentLan = lanMonitor;
        restartPing(config);
        restartDns(config);
        synchronized (multiWanLoop) {
            lastMultiWan = null;
            lastMultiWanAt = 0;
        }
        eyeLoop.restart(0, config.millis(EYE_INTERVAL), this::eyeballsTick);
        multiWanLoop.restart(0, config.millis(MULTI_WAN_INTERVAL), this::multiWanTick);
        lanLoop.restart(200, config.millis(LAN_INTERVAL), run -> lanTick(run, currentLan));
        gatewayLoop.restart(0, config.millis(GATEWAY_INTERVAL), this::refreshGatewayChecks);
        adapterLoop.restart(0, config.millis(ADAPTER_INTERVAL), this::adapterTick);
        wifiLoop.restart(0, config.wifiRefreshSeconds * 1000L, this::wifiTick);
        identityLoop.restart(0, config.millis(IDENTITY_INTERVAL), this::identityTick);
        hardwareLoop.restart(0, config.millis(HARDWARE_INTERVAL), this::hardwareTick);
        interferenceLoop.restart(0, config.millis(INTERFERENCE_INTERVAL), this::interferenceTick);
        pmtuLoop.restart(200, config.millis(PMTU_INTERVAL), this::pmtuTick);
        discoveryLoop.restart(0, config.millis(DEVICE_INTERVAL), run -> discoverTick(run, true));
        upstreamLoop.restart(0, config.millis(UPSTREAM_INTERVAL), run -> discoverTick(run, false));
        restartBandwidth();
    }

    private void eyeballsTick(ProbeLoop.Run run) {
        if (bandwidthRunning || nexusMode) return;
        Settings config = settings;
        long eventEpoch = events.epoch();
        AdapterFacts.Snapshot before = AdapterFacts.capture();
        String path = pathKey(before, Iphlp.ifStats());
        AdapterFacts.Nic primary = before.primary();
        Eyeballs.Report eye = Eyeballs.run(primary != null && primary.hasGlobalV6(), config);
        if (!path.equals(pathKey(AdapterFacts.capture(), Iphlp.ifStats()))) return;
        Assessment ds = DualStack.assess(primary, eye);
        long at = System.currentTimeMillis();
        run.publish(() -> {
            lastEyeballs = eye;
            lastDualStack = ds;
            lastEyeAt = at;
            if (!bandwidthRunning && !nexusMode) events.internet(eventEpoch, eye, at);
            Platform.runLater(() -> run.publish(() -> dashboard.path().updateDualStack(ds, eye, at)));
        });
    }

    private void multiWanTick(ProbeLoop.Run run) {
        if (bandwidthRunning || nexusMode) return;
        Settings config = settings;
        MultiWan.Result result = MultiWan.detect(config, () -> run.current() && !bandwidthRunning && !nexusMode);
        long at = System.currentTimeMillis();
        run.publish(() -> {
            if (bandwidthRunning || nexusMode) return;
            synchronized (multiWanLoop) {
                lastMultiWan = result;
                lastMultiWanAt = at;
            }
            Platform.runLater(() -> run.publish(() -> {
                if (!bandwidthRunning && !nexusMode) dashboard.updateMultiWan(result);
            }));
        });
        Set<String> ips = new LinkedHashSet<>();
        for (MultiWan.Path path: result.paths())
            for (MultiWan.Exit exit: path.exits()) ips.add(exit.publicIp());
        updatePublicProviders(ips, config, run);
    }

    private void lanTick(ProbeLoop.Run run, LanMonitor currentLan) {
        if (bandwidthRunning || nexusMode) return;
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        List<Iphlp.IfStats> stats = Iphlp.ifStats();
        long now = System.currentTimeMillis();
        Iphlp.NeighborSnapshot neighbors = Iphlp.neighborSnapshot();
        Tcpip4199.Poll events = tcpip4199.poll();
        LanAnomalies result = currentLan.sample(adapters, stats, Iphlp.interfaces(),
                neighbors.ok() ? neighbors.neighbors() : null, lastGatewayChecks,
                Tcpip4199.relevant(events.events(), adapters), System.nanoTime(), now);
        run.publish(() -> {
            lastLan = result;
            Platform.runLater(() -> run.publish(() -> dashboard.path().updateLan(result)));
        });
    }

    private void pmtuTick(ProbeLoop.Run run) {
        if (bandwidthRunning || nexusMode) return;
        Settings config = settings;
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        List<Iphlp.IfStats> stats = Iphlp.ifStats();
        String guid = AdapterHeaderModel.effectiveV4Guid(adapters, stats);
        if (guid.isBlank()) return;
        String path = pathKey(adapters, stats);
        AdapterFacts.Nic owner = adapters.nics().stream()
                .filter(nic -> guid.equalsIgnoreCase(nic.guid())).findFirst().orElse(null);
        if (owner == null) return;
        Pmtu.PathMtu measured = Pmtu.discover(config.traceHost, config);
        if (!path.equals(pathKey(AdapterFacts.capture(), Iphlp.ifStats()))) return;
        long at = System.currentTimeMillis();
        run.publish(() -> {
            lastPmtu = measured;
            lastPmtuAt = at;
            Platform.runLater(() -> run.publish(() -> dashboard.path().updatePmtu(measured, owner.mtuV4(), owner.mtuV6(), guid, at)));
        });
    }

    private void refreshGatewayChecks(ProbeLoop.Run run) {
        if (bandwidthRunning || nexusMode) return;
        long eventEpoch = events.epoch();
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        List<LanMonitor.GatewayCheck> checks = new ArrayList<>();
        if (adapters != null) for (AdapterFacts.Nic nic : adapters.nics()) {
            if (nic == null || !nic.up() || nic.category() != AdapterFacts.Category.ETHERNET
                    && nic.category() != AdapterFacts.Category.WIFI) continue;
            String gateway = nic.gatewayV4() == null ? "" : nic.gatewayV4().trim();
            if (gateway.isBlank()) continue;
            Iphlp.NeighborResolution resolution = Iphlp.resolveNeighbor(nic.ifIndex(), gateway);
            checks.add(new LanMonitor.GatewayCheck(nic.ifIndex(), gateway, System.currentTimeMillis(), resolution));
        }
        run.publish(() -> {
            lastGatewayChecks = List.copyOf(checks);
            if (!bandwidthRunning && !nexusMode) events.gateways(eventEpoch, checks);
        });
    }

    private void wifiTick(ProbeLoop.Run run) {
        if (nexusMode) return;
        WifiState wifi = Wifi.capture();
        long at = System.currentTimeMillis();
        run.publish(() -> {
            SystemInfo.Hardware previous = lastHardware;
            lastHardware = new SystemInfo.Hardware(previous == null ? null : previous.primary(), wifi);
            lastHardwareAt = at;
            Platform.runLater(() -> run.publish(() -> dashboard.path().updateWifi(wifi, at)));
        });
    }

    private void adapterTick(ProbeLoop.Run run) {
        if (bandwidthRunning || nexusMode) return;
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        List<Iphlp.IfStats> stats = Iphlp.ifStats();
        String path = pathKey(adapters, stats);
        long at = System.currentTimeMillis();
        run.publish(() -> {
            lastAdapters = adapters;
            lastAdaptersAt = at;
            if (!bandwidthRunning && !nexusMode) events.network(adapters, stats, at);
            AdapterFacts.Nic primary = adapters == null ? null : adapters.primary();
            if (primary != null) factsLocalMac = primary.mac();
            if (!path.equals(observedPath)) {
                observedPath = path;
                lastGatewayChecks = List.of();
                lastPmtu = null;
                lastIdentity = null;
                publicAsn = null;
                egressAsn = null;
                Platform.runLater(() -> run.publish(() -> {
                    dashboard.path().updatePmtu(null, 0, 0, "", at);
                    dashboard.updateIdentity("", "", "", "");
                    dashboard.path().updatePublicProviders(null);
                    dashboard.updateAsnDetail("");
                }));
                pmtuLoop.request();
                identityLoop.request();
                eyeLoop.request();
                gatewayLoop.request();
            }
            Platform.runLater(() -> run.publish(() -> dashboard.path().updateRoutes(adapters, stats, at)));
        });
    }

    private static String pathKey(AdapterFacts.Snapshot adapters, List<Iphlp.IfStats> stats) {
        return adapterPathKey(adapters, AdapterHeaderModel.effectiveV4Guid(adapters, stats)) + "||"
                + adapterPathKey(adapters, AdapterHeaderModel.effectiveV6Guid(adapters, stats));
    }

    private static String adapterPathKey(AdapterFacts.Snapshot adapters, String guid) {
        if (adapters == null) return "";
        for (AdapterFacts.Nic nic: adapters.nics())
            if (guid.equalsIgnoreCase(nic.guid()))
                return guid + "|" + nic.gatewayV4() + "|" + nic.gatewayV6() + "|" + nic.unicastV4() + "|" + nic.unicastV6();
        return "";
    }

    private void identityTick(ProbeLoop.Run run) {
        if (bandwidthRunning || nexusMode) return;
        Settings config = settings;
        AdapterFacts.Snapshot before = AdapterFacts.capture();
        List<Iphlp.IfStats> stats = Iphlp.ifStats();
        String path = pathKey(before, stats);
        String guid = AdapterHeaderModel.effectiveV4Guid(before, stats);
        String guidV6 = AdapterHeaderModel.effectiveV6Guid(before, stats);
        String pathV6 = adapterPathKey(before, guidV6);
        IdentityProbe.Identity id = IdentityProbe.identity(config);
        AdapterFacts.Snapshot after = AdapterFacts.capture();
        List<Iphlp.IfStats> afterStats = Iphlp.ifStats();
        if (!path.equals(pathKey(after, afterStats))
                || !guidV6.equals(AdapterHeaderModel.effectiveV6Guid(after, afterStats))
                || !pathV6.equals(adapterPathKey(after, guidV6))) return;
        long at = System.currentTimeMillis();
        run.publish(() -> {
            publicAsn = id.asnV4();
            lastIdentity = id;
            lastIdentityAt = at;
            Platform.runLater(() -> run.publish(() -> {
                Map<String, Asn> providers = new LinkedHashMap<>();
                if (id.asnV4() != null) providers.put(id.publicV4(), id.asnV4());
                if (id.asnV6() != null) providers.put(id.publicV6(), id.asnV6());
                dashboard.path().updatePublicProviders(providers);
                dashboard.updateIdentity(id.publicV4(), id.publicV6(), guid, guidV6);
                dashboard.updateAsnDetail(id.source());
            }));
            maybeCgnatByPublic();
        });
        Set<String> ips = new LinkedHashSet<>(List.of(id.publicV4(), id.publicV6()));
        for (AdapterFacts.Nic nic: before.nics()) {
            if (!nic.up()) continue;
            for (IphlpUnicast address: nic.unicastV6())
                if (IpTools.isGlobalV6(address.ip())) ips.add(address.ip());
        }
        updatePublicProviders(ips, config, run);
    }

    // CADA IP CONSERVA SU PROPIO ASN; UNA RESPUESTA FALLIDA SE REINTENTA EN LA SIGUIENTE RONDA.
    private void updatePublicProviders(Set<String> ips, Settings config, ProbeLoop.Run run) {
        Map<String, Asn> providers = new LinkedHashMap<>();
        for (String ip: ips) {
            if (!run.current() || closed || bandwidthRunning || nexusMode) return;
            Asn provider = IdentityProbe.asnOf(ip, config);
            if (provider != null) providers.put(ip, provider);
        }
        Platform.runLater(() -> run.publish(() -> dashboard.path().updatePublicProviders(providers)));
    }

    private void hardwareTick(ProbeLoop.Run run) {
        if (bandwidthRunning || nexusMode) return;
        SystemInfo.Hardware hardware = SystemInfo.hardware(settings);
        List<NicHardware.NicDevice> devices = NicHardware.devices();
        int year = Year.now().getValue();
        long at = System.currentTimeMillis();
        logHardware(hardware);
        run.publish(() -> {
            SystemInfo.Hardware previous = lastHardware;
            lastHardware = new SystemInfo.Hardware(hardware.primary(), previous == null ? hardware.wifi() : previous.wifi());
            lastHardwareAt = at;
            Platform.runLater(() -> run.publish(() -> dashboard.path().updateNic(hardware.primary(), devices, year, at)));
        });
    }

    private void interferenceTick(ProbeLoop.Run run) {
        if (bandwidthRunning || nexusMode) return;
        RootStore.Audit roots = RootStore.audit();
        Interference result = new Interference(TlsInspect.inspect(roots), roots, ProxyConfig.capture(), NetServices.services(), Etw.probe());
        long at = System.currentTimeMillis();
        boolean wifi = Wifi.capture().present();
        logInterference(result);
        run.publish(() -> {
            lastInterference = result;
            lastInterferenceAt = at;
            Platform.runLater(() -> run.publish(() -> dashboard.itf().updateInterference(result, wifi, at)));
        });
    }

    // VUELCA LA FOTO DE HARDWARE AL LOG (info): DRIVER, VELOCIDAD, ESTADO DE MEDIO Y ERRORES/DESCARTES DEL NIC, Y EL WIFI
    private void logHardware(SystemInfo.Hardware hw) {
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

    // VUELCA LA FOTO DE INTERFERENCIA AL LOG (info): VEREDICTO TLS, AUDITORIA DE RAICES, PROXY, SERVICIOS Y ETW
    private void logInterference(Interference i) {
        TlsInspect.Verdict tls = i.tls();
        RootStore.Audit r = i.roots();
        ProxyConfig.ProxyState p = i.proxy();
        List<NetServices.Service> down = NetServices.stoppedButShouldRun(i.services(), Wifi.capture().present());
        LOGGER.info(IT, "Interference: TLS={} flagged={} | roots LM={} CU={} userInstalled={} suspicious={} expired={} | wpad={} pac={} | servicesDown={} | etw={} ({})",
                tls.overall(), tls.flaggedHosts(), r.lmTotal(), r.cuTotal(), r.userInstalled().size(),
                r.suspicious().size(), r.expired(), p.wpadResolves(), p.pacProbe().isBlank() ? "none" : p.pacProbe(),
                down.stream().map(NetServices.Service::name).toList(), i.etw().available(), i.etw().reason());
    }

    // EL ARRANQUE ABRE UNA SOLA SESION ELEVADA; SUS RONDAS RESPETAN LA EXCLUSION DEL ANCHO DE BANDA.
    void startDeepDiagnosis() {
        if (closed || deepStarted) return;
        deepStarted = true;
        deepResult.setText("Solicitando permisos…");
        deepPool.submit(() -> {
            try {
                DeepDiagnosis.monitor(() -> settings, () -> !closed && !bandwidthRunning && !nexusMode,
                        () -> Platform.runLater(() -> {
                            if (!closed) deepResult.setText("Ejecutando…");
                        }), this::publishDeepResult);
            } catch (Throwable t) {
                LOGGER.error(IT, "deep diagnosis failed unexpectedly", t);
                publishDeepResult(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.FAILED, false, -1));
            }
        });
    }

    private void publishDeepResult(DeepDiagnosis.DeepResult result) {
        if (closed) return;
        lastDeepDiagnosis = result;
        lastDeepDiagnosisAt = System.currentTimeMillis();
        if (result.dhcp() != null) lanMonitor.updateDhcp(result.dhcp());
        LOGGER.info(IT, "Deep diagnosis: state={} wfpOpened={} code={}", result.state(), result.wfpEngineOpened(), result.wfpCode());
        Platform.runLater(() -> {
            if (!closed) showDeepResult(result);
        });
    }

    // PINTA EL RESULTADO SIN INFERIR: ESTADO + CODIGO OBSERVADO. DECLINED/UNAVAILABLE NO SON ERRORES; FAILED SI LO ES
    private void showDeepResult(DeepDiagnosis.DeepResult r) {
        deepResult.setText("");   // LAS PILDORAS YA CUENTAN EL RESULTADO; LA ETIQUETA SOLO VIVE DURANTE LA CORRIDA
        dashboard.itf().updateDeepDiagnosis(r);
    }

    // AMBOS TEMPORIZADORES COMPARTEN LA EXCLUSION DE TOPOLOGIA, PERO CONSERVAN SU PROPIO INTERVALO.
    private void discoverTick(ProbeLoop.Run run, boolean localRound) {
        if (bandwidthRunning || nexusMode) return;
        Settings config = settings;
        synchronized (topologyLock) {
            if (!run.current() || bandwidthRunning || nexusMode || Thread.currentThread().isInterrupted()) return;
            refreshTopologyFacts(SystemInfo.facts());
            if (localRound) {
                List<TopologySubnet> round = new ArrayList<>();
                Topology.discoverAll(round::add, config);
                if (!run.current() || refreshTopologyFacts(SystemInfo.facts())) return;
                run.publish(() -> publishTopologyRound(round, topologyIds(scannedUpstreamSubnets), config, run::current));
            } else {
                String local = factsLocalV4, gateway = factsGatewayV4;
                if (tracing || local == null || local.isBlank()) return;
                List<String> hops = new ArrayList<>();
                traceSilent(TOPO_V4_ANCHOR, false, hops, config);
                List<TopologySubnet> current = new ArrayList<>();
                TopologyUpstream upstream = Topology.emitUpstream(local, gateway, hops, current::add, config);
                List<TopologySubnet> scanned = Topology.scanUpstream(local, gateway, current, config);
                if (!run.current() || refreshTopologyFacts(SystemInfo.facts())) return;
                run.publish(() -> {
                    scannedUpstreamSubnets = List.copyOf(scanned);
                    recordUpstream(upstream);
                    for (TopologySubnet subnet: scanned) addSubnet(subnet, config, run::current);
                });
            }
        }
    }

    // ACTUALIZA EL ORIGEN DEL RESCAN: LA IP/GATEWAY INICIAL QUEDABA CONGELADA Y SEGUIA BARRENDO LA RED ANTERIOR
    private boolean refreshTopologyFacts(SystemInfo.Facts facts) {
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        AdapterFacts.Nic primary = adapters == null ? null : adapters.primary();
        String local = primary == null ? facts.localV4() : primaryLocalV4(primary);
        String gateway = primary == null ? facts.gatewayV4() : primary.gatewayV4();
        if (local == null || local.isBlank()) local = facts.localV4();
        if (gateway == null || gateway.isBlank()) gateway = facts.gatewayV4();
        int ifIndex = primary == null ? -1 : primary.ifIndex();
        boolean changed = !same(factsLocalV4, local) || !same(factsGatewayV4, gateway) || topologyIfIndex != ifIndex;
        topologyIfIndex = ifIndex;
        factsLocalV4 = local;
        factsLocalV6 = IpTools.isGlobalV6(facts.localV6()) ? facts.localV6() : "";
        factsLinkV6 = facts.localV6Link();
        factsGatewayV4 = gateway;
        factsLocalMac = primary == null ? factsLocalMac : primary.mac();
        factsHost = facts.hostName();
        if (changed) {
            scannedUpstreamSubnets = List.of();
        }
        Platform.runLater(() -> {
            if (IpTools.isCgnat(facts.localV4())) dashboard.setCgnat(TopologyUpstream.CgnatCriterion.SHARED_RANGE);
        });
        return changed;
    }

    private static String primaryLocalV4(AdapterFacts.Nic nic) {
        for (IphlpUnicast address: nic.unicastV4())
            if (IpTools.isPrivate(address.ip()) && !IpTools.isCgnat(address.ip())) return address.ip();
        return "";
    }

    private static boolean same(String a, String b) {
        return Objects.equals(a, b);
    }

    // PUBLICA Y RECONCILIA LA MISMA FOTO COMPLETA: NO SE ELIMINA UNA RAMA ANTES DE HABER PUBLICADO TODA LA RONDA NUEVA
    private void publishTopologyRound(List<TopologySubnet> round, Set<String> retained, Settings config, BooleanSupplier current) {
        Set<String> seen = new HashSet<>(retained == null ? Set.of() : retained);
        for (TopologySubnet subnet: round) {
            addSubnet(subnet, config, current);
            seen.add(topologyCidr(subnet));
        }
        Set<String> snapshot = Set.copyOf(seen);
        topology.reconcile(snapshot);
        long expiredBefore = System.currentTimeMillis() - DEVICE_ENRICH_TTL_MS;
        deviceEnrichedAt.entrySet().removeIf(entry -> entry.getValue() < expiredBefore);
        Platform.runLater(() -> {
            if (current.getAsBoolean()) dashboard.reconcileSubnets(snapshot);
        });
    }

    private Set<String> topologyIds(List<TopologySubnet> subnets) {
        if (subnets == null || subnets.isEmpty()) return Set.of();
        Set<String> ids = new HashSet<>();
        for (TopologySubnet subnet: subnets) ids.add(topologyCidr(subnet));
        return Set.copyOf(ids);
    }

    // REPROGRAMA DNS E INVALIDA LOS RESULTADOS DE LA CONFIGURACION ANTERIOR.
    private void restartDns(Settings config) {
        resolverLoops.values().forEach(ProbeLoop::close);
        resolverLoops.clear();
        health.clear();
        synchronized (lastDnsAggregates) {
            lastDnsAggregates.clear();
            lastDnsAt.clear();
        }
        List<String> types = List.copyOf(config.dnsRecords);
        for (Settings.Resolver resolver: config.resolvers) {
            String ip = resolver.ip();
            ProbeLoop loop = new ProbeLoop("DNS " + ip, scheduler, dnsPool);
            ProbeLoop previous = resolverLoops.put(ip, loop);
            if (previous != null) previous.close();
            loop.restart(200, config.millis(DNS_INTERVAL), run -> {
                if (bandwidthRunning || nexusMode) return;
                if (types.isEmpty()) {
                    Platform.runLater(() -> run.publish(() -> dashboard.updateResolver(ip, "—", "—", DashboardView.DnsStatus.DISABLED)));
                    return;
                }
                long eventEpoch = events.epoch();
                long began = System.nanoTime();
                DnsAggregate measured = DnsCheck.check(ip, config.dnsHostname, types, config.timing(DNS_TIMEOUT));
                long elapsed = (System.nanoTime() - began) / 1_000_000;
                long at = System.currentTimeMillis();
                run.publish(() -> {
                    if (bandwidthRunning || nexusMode) return;
                    synchronized (lastDnsAggregates) {
                        lastDnsAggregates.put(ip, measured);
                        lastDnsAt.put(ip, at);
                    }
                    events.dns(eventEpoch, resolver, config.dnsHostname, measured, config.timing(DNS_TIMEOUT), elapsed, at);
                });
                DashboardView.DnsStatus status = measured.ok() == 0 ? DashboardView.DnsStatus.ERROR
                        : measured.ok() < measured.total() ? DashboardView.DnsStatus.DEGRADED : DashboardView.DnsStatus.OK;
                String avg = Text.msOrDash(measured.ok() > 0 ? Math.round(measured.sumMs() / measured.ok()) : -1);
                String dnssec = Text.msOrDash(Math.round(measured.dnssecMs()));
                Platform.runLater(() -> run.publish(() -> dashboard.updateResolver(ip, avg, dnssec, status)));
            });
        }
        dnsGuardLoop.restart(200, config.millis(DNS_SECURITY_INTERVAL), run -> {
            if (bandwidthRunning || nexusMode || config.resolvers.isEmpty()) return;
            List<DnsHealth> measured = DnsGuard.sweep(List.copyOf(config.resolvers), config.dnsHostname, true, config.timing(DNS_TIMEOUT));
            run.publish(() -> {
                for (DnsHealth current: measured) {
                    DnsHealth previous = health.put(current.ip(), current);
                    if (guardChanged(previous, current))
                        LOGGER.info(IT, "DNS guard {}: hijack={} divergent={} DoT={} DoH={}",
                                current.name(), current.hijack(), current.divergent(), current.dot(), current.doh());
                }
                Platform.runLater(() -> run.publish(() -> dashboard.updateDnsHealth(measured)));
            });
        });
    }

    // ¿CAMBIO ALGUNA SEÑAL DE SALUD FRENTE AL CICLO ANTERIOR? (PRIMERA VEZ SIEMPRE ES CAMBIO)
    private static boolean guardChanged(DnsHealth a, DnsHealth b) {
        return a == null || a.hijack() != b.hijack() || a.divergent() != b.divergent()
                || a.dns53Intercepted() != b.dns53Intercepted() || a.dns53Untrusted() != b.dns53Untrusted()
                || a.dnssecValidates() != b.dnssecValidates() || a.dnssecEnforces() != b.dnssecEnforces()
                || a.dnssecProbed() != b.dnssecProbed()
                || a.dot() != b.dot() || a.doh() != b.doh() || a.hostsShadowed() != b.hostsShadowed();
    }

    // (RE)ARRANCA EL MUESTREO PERIODICO CON EL INTERVALO ACTUAL Y LA VENTANA LIMPIA
    private void restartPing(Settings config) {
        Settings selected = config.copy();
        if (pingOverride != null) {
            selected.pingHost = pingOverride;
            selected.pingFamily = "IPv4";
        }
        Deque<Double> samples = new ArrayDeque<>();
        // LA GENERACION Y EL ESTADO SE REEMPLAZAN JUNTOS: NINGUN ECO ANTERIOR PUEDE REPUBLICARSE.
        synchronized (pingLoop) {
            pingLoop.restart(0, selected.pingIntervalMs, run -> samplePing(run, selected, samples));
            pingSettings = selected;
            lastPing = null;
            lastPingAt = 0;
            events.resetPing(System.currentTimeMillis());
            dashboard.setPingTarget(selected.pingHost);
        }
    }

    private void samplePing(ProbeLoop.Run run, Settings config, Deque<Double> samples) {
        if (bandwidthRunning || nexusMode) return;
        long eventEpoch = events.epoch();
        PingProbe.Result ping = PingProbe.measure(config.pingHost, "IPv6".equalsIgnoreCase(config.pingFamily), config.pingTimeoutMs);
        double rtt = ping.rtt();
        if (!run.current()) return;
        while (samples.size() >= config.pingCount) samples.removeFirst();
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
        run.publish(() -> {
            lastPing = new PingStats(lastMs, minMs, avg, maxMs, jitter, loss, series);
            lastPingAt = at;
            if (!bandwidthRunning && !nexusMode)
                events.ping(eventEpoch, config.pingHost, ping, config.pingTimeoutMs, at);
            Platform.runLater(() -> run.publish(() -> dashboard.updatePing(lastMs, minMs, avg, maxMs, jitter, loss, series)));
        });
    }

    private void runTrace() {
        // GATE DE EXCLUSIVIDAD: NO SE TRAZA MIENTRAS MIDE EL ANCHO DE BANDA (SU FIN LA DISPARA) NI EN MODO NEXUS
        if (tracing || bandwidthRunning || nexusMode) return;
        Settings config = settings;
        long generation = ++traceGeneration;
        tracePending = false;
        tracing = true;
        traceHops.clear();
        dashboard.updateTrace(List.of(), "→ " + settings.traceHost + " · analizando…");
        String host = config.traceHost;
        boolean ipv6 = "IPv6".equalsIgnoreCase(config.traceFamily);
        traceV4Mapped = ipv6 && IpTools.isV4Literal(host);
        // v4-EN-v6: tracert -6 CONTRA UNA v4-MAPEADA NO RUTEA; SE HACE -4 REAL Y SE PINTA COMO ::ffff: EN mapHops
        boolean flag6 = ipv6 && !traceV4Mapped;
        // MISMO CUIDADO QUE EN runBandwidth: FOCO FUERA DEL BOTON ANTES DE DESHABILITARLO PARA NO SALTAR EL SCROLL
        root.requestFocus();
        dashboard.traceRefresh.setDisable(true);

        pool.submit(() -> {
            try {
                Traceroute.trace(host, config.traceMaxHops, config.traceResolve, flag6, config, hop -> {
                    if (generation != traceGeneration) return;
                    traceHops.add(hop);
                    // PUBLICA UNA COPIA INMUTABLE PARA EL REPORTE DESDE EL MISMO HILO QUE AÑADE (SIN CARRERA CON EL FX)
                    lastTrace = List.copyOf(traceHops);
                    lastTraceAt = System.currentTimeMillis();
                    List<String[]> rows = mapHops();
                    int measured = traceHops.size();
                    Platform.runLater(() -> {
                        if (generation == traceGeneration)
                            dashboard.updateTrace(rows, "→ " + host + " · " + measured + " saltos");
                    });
                });
            } catch (IOException | RuntimeException e) {
                LOGGER.warn(IT, "traceroute failed", e);
                Platform.runLater(() -> {
                    if (generation == traceGeneration) dashboard.updateTrace(List.of(), "→ " + host + " · error");
                });
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                // SE CONGELAN LOS SALTOS ANTES DE SOLTAR EL GATE: UN RE-CLIC LIMPIA traceHops MIENTRAS SE RECORRIA
                List<String> answered = answeredIps();
                tracing = false;
                Platform.runLater(() -> {
                    dashboard.traceRefresh.setDisable(false);
                    if (tracePending) runTrace();
                });
                // LA MISMA TRAZA ALIMENTA LA TOPOLOGIA (UNA SOLA, NO DOS)
                if (generation == traceGeneration) feedTopology(answered, config, generation);
            }
        });
    }

    // ALIMENTA LA CADENA ASCENDENTE: LA TRAZA v4 DEL USUARIO SI SIRVE (IPv4 A DESTINO PUBLICO) O UNA v4 SILENCIOSA.
    // YA NO SE DIBUJA LA SALIDA PUBLICA, ASI QUE UNA SEGUNDA TRAZA v6 NO APORTA NODOS A LA TOPOLOGIA LOCAL.
    private void feedTopology(List<String> ips, Settings settings, long generation) {
        boolean ipv6 = "IPv6".equalsIgnoreCase(settings.traceFamily);
        boolean privateV4 = IpTools.isV4Literal(settings.traceHost) && IpTools.isPrivate(settings.traceHost);
        boolean suitable = !ipv6 && !IpTools.isV6Literal(settings.traceHost) && !privateV4;
        List<String> userV4 = suitable && !ips.isEmpty() ? ips : null;
        String sourceLocal = factsLocalV4, sourceGateway = factsGatewayV4;
        pool.submit(() -> {
            try {
                synchronized (topologyLock) {
                    if (generation != traceGeneration || bandwidthRunning || nexusMode || Thread.currentThread().isInterrupted())
                        return;
                    boolean changed = refreshTopologyFacts(SystemInfo.facts());
                    List<String> v4 = changed || !same(sourceLocal, factsLocalV4) || !same(sourceGateway, factsGatewayV4)
                            ? null : userV4;
                    if (v4 == null) {
                        v4 = new ArrayList<>();
                        traceSilent(TOPO_V4_ANCHOR, false, v4, settings);
                    }
                    emitUpstream(v4, settings, generation);
                }
            } catch (CancellationException e) {
                LOGGER.debug(IT, "Upstream discovery cancelled");
            } catch (RuntimeException e) {
                LOGGER.warn(IT, "Upstream discovery failed; retaining the last complete inventory", e);
            }
        });
    }

    // TRAZA SILENCIOSA PARA LA TOPOLOGIA: ACUMULA LAS IP DE LOS SALTOS QUE RESPONDIERON, SIN PINTAR NADA EN LA UI
    private void traceSilent(String host, boolean ipv6, List<String> out, Settings config) {
        try {
            Traceroute.trace(host, 12, false, ipv6, config, h -> {
                if (h.ok() && h.ip() != null && !h.ip().isBlank()) out.add(h.ip());
            });
        } catch (IllegalStateException | IOException e) {
            LOGGER.debug(IT, "topology traceroute failed", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void emitUpstream(List<String> hopIps, Settings config, long generation) {
        List<TopologySubnet> current = new ArrayList<>();
        TopologyUpstream up = Topology.emitUpstream(factsLocalV4, factsGatewayV4, hopIps, current::add, config);
        List<TopologySubnet> scanned = Topology.scanUpstream(factsLocalV4, factsGatewayV4, current, config);
        if (generation != traceGeneration || bandwidthRunning || nexusMode || Thread.currentThread().isInterrupted())
            return;
        if (refreshTopologyFacts(SystemInfo.facts())) return;
        scannedUpstreamSubnets = List.copyOf(scanned);
        recordUpstream(up);
        for (TopologySubnet subnet: scanned) addSubnet(subnet, config, () -> generation == traceGeneration);
    }

    // RESULTADO DE LA TRAZA, COMPARTIDO POR EL CLICK MANUAL Y EL REFRESCO PERIODICO DE LA TOPOLOGIA
    private void recordUpstream(TopologyUpstream up) {
        egressAsn = up.egressAsn();
        privateLevels = up.privateLevels();
        // CADA CRITERIO CGNAT DE LA TRAZA (a/b) SE ENRUTA CON SU EVIDENCIA; NUNCA UN BOOLEANO SIN MOTIVO
        for (TopologyUpstream.CgnatCriterion c: up.reasons()) Platform.runLater(() -> dashboard.setCgnat(c));
        if (up.egressAsn() != null) Platform.runLater(() -> dashboard.updateEgressAsn(up.egressAsn().label()));
        maybeCgnatByPublic();
    }

    // CRITERIO CGNAT (c): EL PRIMER SALTO PUBLICO ESTA EN EL MISMO AS QUE LA IP PUBLICA, CON CAPA PRIVADA POR ENCIMA
    private void maybeCgnatByPublic() {
        if (Topology.cgnatByAsn(privateLevels, egressAsn, publicAsn)) {
            Platform.runLater(() -> dashboard.setCgnat(TopologyUpstream.CgnatCriterion.SAME_ASN));
        }
    }

    private List<String> answeredIps() {
        List<String> ips = new ArrayList<>();
        for (Traceroute.Hop h: traceHops) if (h.ok() && h.ip() != null && !h.ip().isBlank()) ips.add(h.ip());
        return ips;
    }

    // TEXTO DE ESPERA: DISTINGUE "NUNCA SE HA CONSENTIDO" DE "YA SE MIDIO HACE POCO"
    private String bwWaitingSub() {
        if (!settings.bwConsent) return "Pulsa ↻ para medir (usa un servidor de terceros)";
        long mins = (settings.millis(BW_AUTO_INTERVAL) - (System.currentTimeMillis() - settings.bwLastRunAt)) / 60_000;
        return "Medido hace poco · siguiente automática en " + Math.max(1, mins) + " min";
    }

    private void restartBandwidth() {
        if (bandwidthTask != null) bandwidthTask.cancel(false);
        if (!settings.bwConsent) return;
        bandwidthTask = scheduler.scheduleWithFixedDelay(() -> {
            if (settings.bwAutoAllowed() && !nexusMode && !bandwidthRunning && !configInFlight)
                Platform.runLater(() -> {
                    if (settings.bwAutoAllowed() && !nexusMode && !bandwidthRunning && !configInFlight) runBandwidth();
                });
        }, 1000, 1000, TimeUnit.MILLISECONDS);
    }

    private void runBandwidth() {
        if (closed || measuring || nexusMode || configInFlight) return;
        Settings config = settings.copy();
        // PULSAR EL BOTON ES LA ACCION EXPLICITA QUE CONCEDE EL CONSENTIMIENTO; EL SELLO ACOTA LA CADENCIA AUTOMATICA
        config.bwConsent = true;
        config.bwLastRunAt = System.currentTimeMillis();
        if (!Settings.persistAndInstall(config)) Settings.install(config);
        settings = config;
        restartBandwidth();
        measuring = true;
        bandwidthRunning = true;
        // EL FOCO SALE DEL BOTON ANTES DE DESHABILITARLO: SI NO, JAVAFX LO TRAVERSA AL SIGUIENTE CAMPO ENFOCABLE
        // (BAJO EL PLIEGUE) Y EL SCROLLPANE LO REVELA, SALTANDO LA PAGINA
        root.requestFocus();
        dashboard.bwRefresh.setDisable(true);
        dashboard.updateBandwidth(0, false, "DESCARGA", "", "Preparando…");

        Bandwidth.Target target = bandwidthTarget(config);
        boolean ipv6 = "IPv6".equalsIgnoreCase(config.bwFamily);
        pool.submit(() -> {
            try {
                runBandwidth(target, ipv6, config);
            } catch (Throwable t) {
                // SIN ESTA GUARDA UN THROWABLE DEJARIA bandwidthRunning=true PARA SIEMPRE (TODAS LAS SONDAS APAGADAS)
                LOGGER.error(IT, "bandwidth run failed unexpectedly", t);
                Platform.runLater(() -> {
                    if (closed) return;
                    dashboard.updateBandwidth(0, false, "ERROR", "", "Error");
                    dashboard.bwRefresh.setDisable(false);
                    onBandwidthDone();
                });
            }
        });
    }

    // CUERPO DE LA MEDICION (FUERA DEL HILO FX): BUFFERBLOAT + CARGA; LOS CALLBACKS LIBERAN EL GATE VIA onBandwidthDone
    private void runBandwidth(Bandwidth.Target target, boolean ipv6, Settings config) {
        var listener = new Bandwidth.Listener() {
            private Bufferbloat bloat;

            @Override
            public void starting(int attempt, int attempts) throws InterruptedException {
                if (closed) throw new InterruptedException();
                bloat = Bufferbloat.forAnchor(factsGatewayV4, config);
                bloat.start();
                Platform.runLater(() -> {
                    if (closed) return;
                    dashboard.setBandwidthResults("—", "—", "—");
                    dashboard.updateBandwidth(0, false, "PREPARANDO", "",
                            "Intento " + attempt + "/" + attempts + " · midiendo latencia en reposo…");
                });
                Thread.sleep(config.millis(BLOAT_BASELINE));
            }

            @Override
            public void retrying(int retry, int retries, String reason) {
                // DESCARTA LA MUESTRA FALLIDA ANTES DE CREAR OTRA LINEA BASE Y OTROS SOCKETS.
                if (bloat != null) bloat.finish();
                bloat = null;
                Platform.runLater(() -> {
                    if (!closed) dashboard.updateBandwidth(0, false, "REINTENTO", "",
                            "Reintento " + retry + "/" + retries + " · " + Text.dash(reason));
                });
            }

            @Override
            public void phase(boolean upload) {
                bloat.phase(upload ? Bufferbloat.Phase.UPLOAD : Bufferbloat.Phase.DOWNLOAD);
                Platform.runLater(() -> {
                    if (!closed) dashboard.updateBandwidthPhase(upload,
                            upload ? "SUBIDA" : "DESCARGA", upload ? "Midiendo subida…" : "Midiendo descarga…");
                });
            }

            @Override
            public void progress(boolean upload, double mbps) {
                bloat.phase(upload ? Bufferbloat.Phase.UPLOAD : Bufferbloat.Phase.DOWNLOAD);
                // LATENCIA BAJO CARGA EN VIVO: LA ULTIMA MUESTRA DEL MUESTREADOR DE BUFFERBLOAT (VACIO SIN ICMP)
                int rtt = bloat.lastMs();
                String ping = rtt >= 0 ? "ping " + rtt + " ms" : "";
                Platform.runLater(() -> {
                    if (!closed) dashboard.updateBandwidth(mbps, upload, upload ? "SUBIDA" : "DESCARGA",
                            ping, upload ? "Midiendo subida…" : "Midiendo descarga…");
                });
            }

            @Override
            public void settle(boolean upload, boolean nextPhase) {
                bloat.phase(Bufferbloat.Phase.TRANSITION);
                if (!nextPhase) {
                    Platform.runLater(() -> {
                        if (!closed) dashboard.transitionBandwidthToZero(upload, false, null);
                    });
                    return;
                }
                CountDownLatch settled = new CountDownLatch(1);
                Platform.runLater(() -> {
                    if (closed) settled.countDown();
                    else dashboard.transitionBandwidthToZero(upload, true, settled::countDown);
                });
                try {
                    settled.await(GAUGE_SETTLE_TIMEOUT_MS, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            @Override
            public void finished(double dl, double ul, double jitter) {
                BufferbloatResult r = bloat.finish();
                bloat = null;
                lastBloat = r;
                lastBloatAt = System.currentTimeMillis();
                // RETIENE EL RESULTADO DE ANCHO DE BANDA (ANTES SE PINTABA Y SE DESCARTABA)
                lastBandwidth = new BandwidthResult(dl, ul, jitter, true, "");
                lastBandwidthAt = System.currentTimeMillis();
                LOGGER.info(IT, "Bufferbloat {} baseline={}ms downBloat={}ms upBloat={}ms p95Down={}ms p95Up={}ms upload={}",
                        r.grade(), r.baselineMs(), r.downBloatMs(), r.upBloatMs(), r.p95Down(), r.p95Up(), r.upPresent());
                Platform.runLater(() -> {
                    if (closed) return;
                    // LA AGUJA YA VUELVE A CERO AL CERRAR LA FASE; LOS PROMEDIOS PERMANECEN EN LA FILA DE RESULTADOS
                    boolean showUpload = ul > 0;
                    dashboard.updateBandwidth(0, showUpload, "COMPLETADO", "", "Completado");
                    dashboard.setBandwidthResults(Text.rateLine(dl), Text.rateLine(ul), Math.round(jitter) + " ms");
                    // BUFFERBLOAT: REPOSO, p95 Y VEREDICTO VIVEN AHORA EN LA FILA DE STATS DEL ANCHO DE BANDA
                    dashboard.updateBufferbloat(r);
                    dashboard.bwRefresh.setDisable(false);
                    onBandwidthDone();
                });
            }

            @Override
            public void failed(String reason) {
                BufferbloatResult r = bloat != null ? bloat.finish()
                        : new BufferbloatResult(-1, -1, -1, "N/A", -1, -1, false);
                bloat = null;
                lastBloat = r;
                lastBloatAt = System.currentTimeMillis();
                // ESTADO FALLIDO HONESTO: SIN VELOCIDADES (NaN -> null EN EL JSON), CON EL MOTIVO
                lastBandwidth = new BandwidthResult(Double.NaN, Double.NaN, Double.NaN, false, reason);
                lastBandwidthAt = System.currentTimeMillis();
                Platform.runLater(() -> {
                    if (closed) return;
                    dashboard.updateBandwidth(0, false, "ERROR", "", "Error");
                    dashboard.updateBufferbloat(r);
                    dashboard.bwRefresh.setDisable(false);
                    onBandwidthDone();
                });
            }
        };
        try {
            Bandwidth.run(listener, target, config.bwDurationSec, ipv6, config);
        } finally {
            if (listener.bloat != null) listener.bloat.finish();
        }
    }

    // FIN DEL ANCHO DE BANDA: LIBERA EL GATE Y, LA PRIMERA VEZ, DISPARA LA PRIMERA RONDA DE TODO LO DEMAS
    private void onBandwidthDone() {
        if (closed) return;
        // REINICIAR SONDAS TAMBIEN MODIFICA CONTROLES; TODA LA TRANSICION PERTENECE AL HILO FX.
        if (!Platform.isFxApplicationThread()) {
            Platform.runLater(this::onBandwidthDone);
            return;
        }
        measuring = false;
        bandwidthRunning = false;
        if (!started) {
            started = true;
            startProbes();
            runTrace();
        } else if (tracePending) {
            runTrace();
        }
    }

    // TRADUCE EL SERVIDOR ELEGIDO A UN OBJETIVO: iperf3 DE DATAPACKET O EL PERSONALIZADO (HTTP / iPerf)
    private Bandwidth.Target bandwidthTarget(Settings settings) {
        if (Settings.BW_QRO.equals(settings.bwServer)) {
            return new Bandwidth.Target(Bandwidth.Mode.IPERF, Settings.BW_QRO_IP, Settings.IPERF_PORT);
        }
        if (Settings.BW_DAL.equals(settings.bwServer)) {
            return new Bandwidth.Target(Bandwidth.Mode.IPERF, Settings.BW_DAL_IP, Settings.IPERF_PORT);
        }
        // PERSONALIZADO: EL PROTOCOLO ELEGIDO DECIDE EL MODO; PARA iPerf EL HOST ES UNA IP Y EL PUERTO 5201
        Bandwidth.Mode mode = "HTTP".equalsIgnoreCase(settings.bwCustomProtocol)
                ? Bandwidth.Mode.HTTP : Bandwidth.Mode.IPERF;
        return new Bandwidth.Target(mode, settings.bwCustomHost, Settings.IPERF_PORT);
    }

    // ===================== MAPEOS A FILAS DE LA UI =====================

    // CADA SUBRED DESCUBIERTA SE INSERTA/ACTUALIZA (upsert, DIFF EN RESCAN); LUEGO OUI + DNS INVERSO REFRESCAN CADA FILA
    private void addSubnet(TopologySubnet s, Settings config, BooleanSupplier current) {
        List<DashboardView.DeviceRow> rows = new ArrayList<>();
        for (TopologyHost h: s.hosts()) {
            String routerName = h.router() ? (h.ip().equals(s.cidr()) ? s.label() : "Router") : null;
            rows.add(hostRow(h, routerName));
        }
        // EL ID DEL SALTO NO CONFUNDE LA VENTANA SONDEADA CON UNA MASCARA DE RED CONFIRMADA.
        String label = s.label();
        String cidr = topologyCidr(s);
        String detail = s.kind() == Topology.Kind.ONT ? ontRouterIp(s) : cidr;
        String glyph = subnetGlyph(s.kind());
        Platform.runLater(() -> {
            if (current.getAsBoolean())
                dashboard.upsertSubnet(cidr, label, glyph, s.kind(), s.layout(), s.order(), rows,
                        s.coverage(), detail);
        });
        // RETENCION DEL MODELO: MISMAS SEMILLAS QUE ALIMENTAN LA UI, PARA QUE EL REPORTE NO RASPE EL DASHBOARD
        List<TopoSeed> seeds = new ArrayList<>(s.hosts().size());
        for (TopologyHost h: s.hosts()) {
            String mac = h.mac() == null || h.mac().isBlank() ? "" : h.mac();
            String identity = h.evidence().model() + ' ' + h.evidence().announcedName();
            seeds.add(new TopoSeed(h.ip(), mac,
                    h.router(), DeviceKind.classify(null, identity, h.router(), h.evidence().android()).label(),
                    h.v6(), h.v6Local(), h.evidence()));
        }
        topology.upsert(cidr, label, glyph, s.kind(), s.layout(), s.order(), seeds, s.coverage());
        // EL BADGE CGNAT LO ENRUTA emitUpstream CON SU CRITERIO (a/b); AQUI NO SE FIJA UN BOOLEANO SIN MOTIVO

        // FABRICANTE (OUI) Y NOMBRE (DNS INVERSO) POR FILA: SOLO LOS CAMPOS RESUELTOS; LA FUSION VIVE EN updateDeviceRows.
        // EL LOTE SE PUBLICA EN UN SOLO runLater (COMO LAS PILDORAS DNS): 500 DISPOSITIVOS ERAN 500 SALTOS AL HILO FX
        List<TopologyHost> due = new ArrayList<>();
        long enrichAt = System.currentTimeMillis();
        for (TopologyHost h: s.hosts()) {
            String key = cidr + '|' + h.ip() + '|' + (h.mac() == null ? "" : h.mac());
            Long previous = deviceEnrichedAt.putIfAbsent(key, enrichAt);
            if (previous == null) {
                due.add(h);
            } else if (enrichAt - previous >= DEVICE_ENRICH_TTL_MS
                    && deviceEnrichedAt.replace(key, previous, enrichAt)) {
                due.add(h);
            }
        }
        if (due.isEmpty()) return;

        List<DashboardView.DeviceFacts> batch = Collections.synchronizedList(new ArrayList<>(due.size()));
        CountDownLatch pending = new CountDownLatch(due.size());
        CompletableFuture<List<DashboardView.DeviceFacts>> result = new CompletableFuture<>();
        List<Future<?>> work = new CopyOnWriteArrayList<>();
        Runnable publish = () -> {
            synchronized (batch) {
                result.complete(List.copyOf(batch));
            }
        };
        result.thenAccept(done -> {
            if (!done.isEmpty()) Platform.runLater(() -> {
                if (current.getAsBoolean()) dashboard.updateDeviceRows(cidr, done);
            });
        });
        // EL PLAZO CORRE EN EL PROGRAMADOR; NUNCA ESPERA DETRAS DE LOS NOMBRES QUE INTENTA ACOTAR.
        ScheduledFuture<?> cutoff = scheduler.schedule(() -> {
            publish.run();
            work.forEach(task -> task.cancel(true));
            for (TopologyHost h: due) {
                String key = cidr + '|' + h.ip() + '|' + (h.mac() == null ? "" : h.mac());
                deviceEnrichedAt.remove(key, enrichAt);
            }
        }, config.millis(ENRICH_BUDGET), TimeUnit.MILLISECONDS);
        for (TopologyHost h: due) {
            Future<?> task = enrich.submit(() -> {
                String key = cidr + '|' + h.ip() + '|' + (h.mac() == null ? "" : h.mac());
                try {
                    if (!current.getAsBoolean() || result.isDone()) {
                        deviceEnrichedAt.remove(key, enrichAt);
                        return;
                    }
                    String vendor = h.mac() == null || h.mac().isBlank() ? null : Oui.vendor(h.mac());
                    String host = SystemInfo.reverseName(h.ip(), config);
                    if (Thread.currentThread().isInterrupted() || result.isDone() || !current.getAsBoolean()) return;
                    // mDNS/NBNS LOCALES NO IDENTIFICAN EQUIPOS DETRAS DEL ROUTER; SOLO EL PTR PUEDE APORTAR SU NOMBRE.
                    boolean upstream = s.kind() == Topology.Kind.UPSTREAM_ROUTER || s.kind() == Topology.Kind.ONT;
                    String announced = upstream ? "" : LanName.of(h.ip(), config);
                    String adbName = h.evidence().announcedName();
                    String identity = (host == null ? "" : host) + ' ' + announced + ' ' + adbName + ' '
                            + h.evidence().model();
                    if (vendor == null && host == null && announced.isEmpty() && !h.evidence().android()) return;
                    DeviceKind kind = DeviceKind.classify(vendor, identity, h.router(), h.evidence().android());
                    String name = h.router() && h.ip().equals(s.cidr()) && s.label() != null && !s.label().isBlank() ? s.label()
                            : h.router() ? "Router"
                              : host != null ? host : !adbName.isEmpty() ? adbName
                                                      : !h.evidence().model().isEmpty() ? h.evidence().model() : h.ip();
                    // MISMA FUSION QUE LA UI, RETENIDA EN EL MODELO PARA EL REPORTE
                    String mac = h.mac() == null ? "" : h.mac();
                    String localName = announced.isEmpty() ? adbName : announced;
                    synchronized (batch) {
                        if (!current.getAsBoolean() || result.isDone()) {
                            deviceEnrichedAt.remove(key, enrichAt);
                            return;
                        }
                        topology.enrich(cidr, h.ip(), mac, name, kind.label(), vendor, localName);
                        batch.add(new DashboardView.DeviceFacts(h.ip(), mac, Fluent.glyphFor(kind),
                                h.router() ? ACCENT_300 : N300, name, kind.label(), vendor != null ? vendor : "—", localName));
                    }
                } finally {
                    pending.countDown();
                    if (pending.getCount() == 0) {
                        cutoff.cancel(false);
                        publish.run();
                    }
                }
            });
            work.add(task);
            if (result.isDone()) task.cancel(true);
        }
    }

    private String topologyCidr(TopologySubnet subnet) {
        String id = subnet.cidr() == null || subnet.cidr().isBlank() ? subnet.label() : subnet.cidr();
        if (subnet.kind() == Topology.Kind.UPSTREAM_ROUTER || subnet.kind() == Topology.Kind.ONT)
            return id + " · vía " + factsGatewayV4 + " / " + factsLocalV4 + " (interfaz " + topologyIfIndex + ')';
        return id;
    }

    private static String ontRouterIp(TopologySubnet subnet) {
        for (TopologyHost host: subnet.hosts())
            if (host.router() && !host.ip().equals(subnet.cidr())) return host.ip();
        return subnet.cidr();
    }

    private DashboardView.DeviceRow hostRow(TopologyHost h, String routerName) {
        // EL PROPIO EQUIPO QUE ESCANEA NO TIENE ENTRADA ARP DE SI MISMO: SE RELLENA CON SUS DATOS (MAC ACTIVO, NOMBRE, OUI)
        boolean self = h.ip().equals(factsLocalV4);
        String hmac = h.mac() == null || h.mac().isBlank() ? "" : h.mac();
        if (self && hmac.isEmpty() && factsLocalMac != null) hmac = factsLocalMac;
        String vendor = !hmac.isBlank() ? Oui.vendor(hmac) : null;
        String name = routerName != null && !routerName.isBlank() ? routerName
                : self && factsHost != null && !factsHost.isBlank() ? factsHost
                  : !h.evidence().announcedName().isBlank() ? h.evidence().announcedName()
                    : !h.evidence().model().isBlank() ? h.evidence().model() : h.ip();
        String hostname = self && factsHost != null ? factsHost : "";
        String identity = (self ? name : "") + ' ' + h.evidence().model() + ' ' + h.evidence().announcedName();
        DeviceKind kind = DeviceKind.classify(vendor, identity, h.router(), h.evidence().android());
        String v6 = self && factsLocalV6 != null && !factsLocalV6.isBlank() ? factsLocalV6
                : h.v6().isBlank() ? "—" : h.v6();
        String v6Local = self && factsLinkV6 != null && !factsLinkV6.isBlank() ? factsLinkV6
                : h.v6Local().isBlank() ? "—" : h.v6Local();
        return new DashboardView.DeviceRow(Fluent.glyphFor(kind), h.router() ? ACCENT_300 : N300, name, kind.label(),
                vendor == null || vendor.isBlank() ? "—" : vendor, h.ip(), v6, v6Local,
                hmac.isBlank() ? "—" : hmac, "Conectado", GREEN, hostname, h.evidence());
    }

    private static String subnetGlyph(Topology.Kind kind) {
        return switch (kind) {
            case PRIMARY_DHCP -> I_NETWORK;
            case SECONDARY_ROUTER, UPSTREAM_ROUTER -> I_ROUTE;
            case ONT -> I_NETWORK;
        };
    }

    private List<String[]> mapHops() {
        return displayHops(traceHops, traceV4Mapped);
    }

    // AGRUPA SOLO LA PRESENTACIÓN; LA TRAZA CRUDA CONSERVA CADA TTL PARA TOPOLOGÍA, EVENTOS Y REPORTE.
    static List<String[]> displayHops(List<Traceroute.Hop> source, boolean v4Mapped) {
        List<String[]> rows = new ArrayList<>();
        for (int index = 0; index < source.size(); index++) {
            Traceroute.Hop h = source.get(index);
            if (!h.ok()) {
                int end = index;
                while (end + 1 < source.size() && !source.get(end + 1).ok()) end++;
                int count = end - index + 1;
                String number = count == 1 ? Integer.toString(h.n())
                        : h.n() + "–" + source.get(end).n();
                rows.add(new String[]{number, N600, "· · ·",
                        count == 1 ? "sin respuesta" : "sin respuesta x" + count, ""});
                index = end;
                continue;
            }
            // EN MODO v4-EN-v6, LOS SALTOS v4 SE MUESTRAN COMO ::ffff:a.b.c.d PARA REFLEJAR EL MODO
            String ip = h.ip();
            if (v4Mapped && IpTools.isV4Literal(ip)) ip = "::ffff:" + ip;
            rows.add(new String[]{
                    Integer.toString(h.n()), GREEN, ip, h.host(), h.ms()});
        }
        return rows;
    }
}
