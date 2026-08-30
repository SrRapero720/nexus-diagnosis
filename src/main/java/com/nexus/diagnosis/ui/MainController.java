package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.*;
import com.nexus.diagnosis.net.*;
import com.nexus.diagnosis.report.DiagnosisReport;
import com.nexus.diagnosis.report.LiveTopology;
import com.nexus.diagnosis.report.LiveTopology.TopoSeed;
import com.nexus.diagnosis.report.PathVerdict;
import com.nexus.diagnosis.report.PdfReportRenderer;
import com.nexus.diagnosis.report.ReportCollector;
import com.nexus.diagnosis.report.ReportInput;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ContentDisplay;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.TextArea;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.time.Year;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.DoubleConsumer;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.ui.Fluent.ACCENT_300;
import static com.nexus.diagnosis.ui.Fluent.AMBER;
import static com.nexus.diagnosis.ui.Fluent.GREEN;
import static com.nexus.diagnosis.ui.Fluent.I_GLOBE;
import static com.nexus.diagnosis.ui.Fluent.I_NETWORK;
import static com.nexus.diagnosis.ui.Fluent.I_ROUTE;
import static com.nexus.diagnosis.ui.Fluent.I_SAVE;
import static com.nexus.diagnosis.ui.Fluent.I_SETTING;
import static com.nexus.diagnosis.ui.Fluent.I_SHIELD;
import static com.nexus.diagnosis.ui.Fluent.N300;
import static com.nexus.diagnosis.ui.Fluent.N600;
import static com.nexus.diagnosis.ui.Fluent.TEXT;
import static com.nexus.diagnosis.ui.Fluent.icon;
import static com.nexus.diagnosis.ui.Fluent.iconChip;
import static com.nexus.diagnosis.ui.Fluent.styled;
import com.nexus.diagnosis.nexus.ClientView;
import com.nexus.diagnosis.nexus.OrchestratorView;
import com.nexus.diagnosis.win.Etw;
import com.nexus.diagnosis.win.IcmpEcho;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.NetServices;
import com.nexus.diagnosis.win.NicHardware;
import com.nexus.diagnosis.win.RootStore;
import com.nexus.diagnosis.win.Tcpip4199;
import com.nexus.diagnosis.win.Wifi;

/**
 * Controlador raiz: arma el marco de ventana, alterna dashboard/configuracion y orquesta las sondas
 * de red en hilos de fondo segun los ajustes editables, volcando cada resultado al hilo de JavaFX.
 */
public final class MainController {
    private static final Marker IT = MarkerManager.getMarker(MainController.class.getSimpleName());
    // PLAZO DEL LOTE DE ENRIQUECIMIENTO: LO QUE NO RESOLVIO A TIEMPO ENTRA EN EL SIGUIENTE BARRIDO, NO CUELGA EL LOTE
    private static final long ENRICH_BATCH_TIMEOUT_MS = 45_000;
    // EL INVENTARIO SE REFRESCA CADA 15 s; OUI/PTR/NBNS SON MAS CAROS Y SOLO SE REPITEN CUANDO CADUCA SU IDENTIDAD
    private static final long DEVICE_ENRICH_TTL_MS = 10 * 60_000L;
    private static final long GAUGE_SETTLE_TIMEOUT_MS = 2_000L;
    // ARP ACTIVO ES BARATO, PERO NO DEBE GENERAR UNA SOLICITUD POR INTERFAZ CADA SEGUNDO
    private static final long GATEWAY_CHECK_INTERVAL_MS = 5_000;
    private static final long ADAPTER_UI_REFRESH_MS = 5_000;
    private static final long HAPPY_EYEBALLS_REFRESH_MS = 15_000;
    private static final long MULTI_WAN_REFRESH_MS = 60_000;
    // ANCLAS SILENCIOSAS DE LA CADENA ASCENDENTE: REVELAN LOS PRIMEROS SALTOS DEL ISP POR FAMILIA (EL DESTINO NO IMPORTA)
    private static final String TOPO_V4_ANCHOR = "1.1.1.1";
    // EL INVENTARIO LOCAL RESPONDE EN SEGUNDOS; LA TRAZA ASCENDENTE ES MAS CARA Y SOLO SE RENUEVA CADA DOS MINUTOS
    private static final long TOPO_LOCAL_REFRESH_MS = 15_000L, TOPO_UPSTREAM_REFRESH_MS = 2 * 60_000L;

    private final StackPane root = new StackPane();

    private final Settings settings = Settings.get();
    private final StackPane views = new StackPane();
    private Region bar;
    private DashboardView dashboard;
    private Node dashNode;
    private Node configNode;
    private Node nexusNode;
    private Runnable nexusStop;
    // GATE DE PAUSA: MIENTRAS EL MODO NEXUS ESTA ACTIVO, LAS SONDAS PROGRAMADAS SE SALTAN
    private volatile boolean nexusMode;
    // CONTROL DEL DIAGNOSTICO PROFUNDO: BOTON CON ESCUDO UAC Y LINEA DE RESULTADO HONESTA
    private Button deepBtn;
    private Label deepResult;

    // SONDAS: POOL PUNTUAL, POOL DE ENRIQUECIMIENTO Y UN PROGRAMADOR (HILOS DAEMON DE ThreadTool)
    private final ExecutorService pool = Executors.newFixedThreadPool(4, ThreadTool.daemon("nexus-probe"));
    // ENRIQUECIMIENTO DE DISPOSITIVOS (OUI + DNS INVERSO): APARTE PORQUE EL PTR PUEDE BLOQUEAR SEGUNDOS
    private final ExecutorService enrich = Executors.newFixedThreadPool(6, ThreadTool.daemon("nexus-enrich"));
    // DIAGNOSTICO PROFUNDO APARTE: RETIENE SU HILO HASTA ~68 s (PROMPT DEL UAC + reap) Y AHOGARIA EL POOL DE SONDAS
    private final ExecutorService deepPool = Executors.newSingleThreadExecutor(ThreadTool.daemon("nexus-deep"));
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(ThreadTool.daemon("nexus-ping"));
    private final Deque<Double> pingWindow = new ArrayDeque<>();
    private final List<Traceroute.Hop> traceHops = new ArrayList<>();
    private volatile boolean traceV4Mapped;
    private volatile ScheduledFuture<?> pingTask;
    private volatile ScheduledFuture<?> dnsTask;
    private volatile ScheduledFuture<?> eyeTask;
    private volatile ScheduledFuture<?> multiWanTask;
    private volatile boolean tracing;
    private volatile boolean measuring;
    // GATE DE EXCLUSIVIDAD: MIENTRAS MIDE EL ANCHO DE BANDA, LAS DEMAS SONDAS SE SALTAN
    private volatile boolean bandwidthRunning;
    private volatile boolean started;
    private volatile boolean pingInFlight;
    private volatile boolean eyeInFlight;
    private volatile boolean multiWanInFlight;
    private volatile boolean discovering;
    private volatile boolean discoveryScheduled;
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
    // ULTIMA FOTO DE HARDWARE; wifiTask REFRESCA LA RADIO INDEPENDIENTEMENTE DE LA RUTA PRIMARIA
    private volatile SystemInfo.Hardware lastHardware;
    private volatile ScheduledFuture<?> wifiTask;
    private volatile boolean hardwareInFlight;
    // PATH MTU Y FOTO DE ADAPTADORES/RUTAS QUE CONSUME LA VISTA DE RUTA
    private volatile Pmtu.PathMtu lastPmtu;
    private volatile boolean pmtuInFlight;
    private volatile String lastPmtuGuid = "";
    private String observedPmtuGuid = "";
    private long pmtuGeneration;
    private volatile AdapterFacts.Snapshot lastAdapters;
    // MONITOR RODANTE DE LA LAN: CINCO INTERVALOS POR NIC + DAD/ARP; DHCP SE ACTUALIZA DESDE EL HELPER ELEVADO
    private final LanMonitor lanMonitor = new LanMonitor();
    // EVENTO SYSTEM/TCPIP 4199: LA INSTANCIA CONSERVA LA MARCA DE AGUA Y NUNCA IMPORTA HISTORIAL.
    private final Tcpip4199 tcpip4199 = new Tcpip4199();
    private volatile LanAnomalies lastLan;
    private volatile List<LanMonitor.GatewayCheck> lastGatewayChecks = List.of();
    private volatile long lastGatewayCheckAt;
    private volatile boolean gatewayCheckInFlight;
    private volatile ScheduledFuture<?> lanTask;
    private volatile boolean lanInFlight;
    // SELLOS DE MEDICION (epoch-ms) PARA EL REPORTE Y LA FRESCURA INTERNA DE CADA SONDA
    private volatile long lastBloatAt, lastEyeAt, lastPmtuAt, lastHardwareAt, lastAdaptersAt;
    // ULTIMA FOTO DE INTERFERENCIA: TLS, PROXY, SERVICIOS Y ETW SE LEEN DE UNA VEZ
    private volatile Interference lastInterference;
    // SELLO DE MEDICION DE LA INTERFERENCIA PARA EL REPORTE
    private volatile long lastInterferenceAt;
    // ULTIMO DIAGNOSTICO PROFUNDO: DATOS ELEVADOS O UN ESTADO HONESTO CUANDO NO SE MIDIO
    private volatile DeepDiagnosis.DeepResult lastDeepDiagnosis;
    // ULTIMA SALUD DNS POR RESOLVER Y CONTADOR DE CICLO DE LAS SONDAS CARAS
    private final Map<String, DnsHealth> health = new ConcurrentHashMap<>();
    private volatile int dnsCycle;
    private volatile boolean dnsGuardInFlight;
    private volatile boolean dnsGuardPending;
    private volatile long dnsGeneration;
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
    private volatile boolean configInFlight;
    private volatile List<TopologySubnet> upstreamSubnets = List.of();
    private volatile long lastTopologyUpstreamAt;
    private volatile String factsHost;

    MainController() {
        root.getStyleClass().add("nx-app-bg");
        dashboard = new DashboardView();
        dashboard.setIpEditAction(this::openIpEditor);
        dashboard.setDeviceActions(new DashboardView.DeviceActions() {
            @Override public void ping(DashboardView.DeviceRow device) { pingDevice(device); }
            @Override public void wake(DashboardView.DeviceRow device) { wakeDevice(device); }
            @Override public void scan(DashboardView.DeviceRow device) { scanDevice(device); }
        });
        dashNode = dashboard.node();
        views.getChildren().add(dashNode);

        // LA UI LLENA LA VENTANA DE BORDE A BORDE (SIN ISLA NI MARGEN)
        bar = titleBar();
        VBox frame = new VBox(bar, views);
        frame.getStyleClass().add("nx-window-frame");
        VBox.setVgrow(views, Priority.ALWAYS);
        root.getChildren().add(frame);

        // DIAGNOSTICO PROFUNDO: BOTON Y RESULTADO VIVEN EN LA SECCION "INTERFERENCIA"
        dashboard.itf().setDeepControls(deepBtn, deepResult);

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

        LOGGER.info(IT, "Dashboard UI built");
    }

    StackPane node() { return root; }

    void close() {
        Runnable stop = nexusStop;
        nexusStop = null;
        if (stop != null) stop.run();
        scheduler.shutdownNow();
        PortScanner.Handle scan = activePortScan;
        if (scan != null) scan.cancel();
        portScanner.close();
        pool.shutdownNow();
        enrich.shutdownNow();
        deepPool.shutdownNow();
    }

    // REUNE LOS HANDOFFS Y DELEGA EN EL COLECTOR; NO SONDEA NI TOCA NODOS FX.
    // LA EXPORTACION DEBE INVOCARLO FUERA DEL HILO FX
    DiagnosisReport buildReport() {
        ReportInput in = new ReportInput(System.currentTimeMillis(), factsHost, lastIdentity, publicAsn, egressAsn,
                privateLevels, factsLocalV4, factsGatewayV4, lastIdentityAt, lastAdapters, lastAdaptersAt,
                lastPmtu, lastPmtuAt, lastBloat, lastBloatAt, lastEyeballs, lastDualStack, lastEyeAt, lastPing,
                lastPingAt, lastTrace, lastTraceAt, lastBandwidth, lastBandwidthAt, lastHardware, lastHardwareAt,
                lastLan, List.copyOf(health.values()), lastInterference, lastInterferenceAt, lastDeepDiagnosis,
                lastDeepDiagnosisAt, topology, settings);
        return ReportCollector.collect(in);
    }

    // EXPORTA EL REPORTE A PDF: EL DIALOGO DE GUARDADO VA EN EL HILO FX Y LA GENERACION/ESCRITURA EN EL POOL DE SONDAS
    private void exportReport(Button btn) {
        FileChooser fc = new FileChooser();
        fc.setTitle("Guardar reporte en PDF");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("PDF", "*.pdf"));
        fc.setInitialFileName(PdfReportRenderer.suggestedName(System.currentTimeMillis()));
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
        VBox brand = new VBox(styled("Nexus Diagnosis", "nx-card-title"),
                styled("Diagnóstico de internet y red local", "nx-sub"));

        // EL DIAGNOSTICO PROFUNDO VIVE EN "INTERFERENCIA"; EN LA CABECERA SOLO QUEDA CONFIGURACION
        deepResult = styled("", "nx-sub");
        deepBtn = new Button("Diagnóstico profundo");
        deepBtn.setGraphic(icon(I_SHIELD, 14, AMBER));
        deepBtn.getStyleClass().add("nx-btn");
        deepBtn.setOnAction(e -> runDeepDiagnosis());

        Button reportBtn = new Button("Reporte en PDF");
        reportBtn.setGraphic(icon(I_SAVE, 14, TEXT));
        reportBtn.getStyleClass().add("nx-btn");
        reportBtn.setOnAction(e -> exportReport(reportBtn));

        Button nexusBtn = new Button("Modo Nexus");
        nexusBtn.setGraphic(icon(I_GLOBE, 14, TEXT));
        nexusBtn.getStyleClass().add("nx-btn");
        nexusBtn.setOnAction(e -> chooseNexusRole());

        Button configBtn = new Button("Configuración");
        configBtn.setGraphic(icon(I_SETTING, 14, TEXT));
        configBtn.getStyleClass().add("nx-btn");
        configBtn.setOnAction(e -> openConfig());

        HBox identity = new HBox(12, iconChip(I_NETWORK), brand);
        identity.setAlignment(Pos.CENTER_LEFT);
        HBox actions = new HBox(10, reportBtn, nexusBtn, configBtn);
        actions.setAlignment(Pos.CENTER_RIGHT);

        Node generalState = dashboard.overviewNode();
        BorderPane header = new BorderPane();
        header.setLeft(identity);
        header.setCenter(generalState);
        header.setRight(actions);
        BorderPane.setAlignment(identity, Pos.CENTER_LEFT);
        BorderPane.setAlignment(generalState, Pos.CENTER);
        BorderPane.setAlignment(actions, Pos.CENTER_RIGHT);
        BorderPane.setMargin(generalState, new Insets(0, 44, 0, 44));
        header.getStyleClass().add("nx-titlebar");
        reportBtn.setAccessibleText("Reporte en PDF");
        nexusBtn.setAccessibleText("Modo Nexus");
        configBtn.setAccessibleText("Configuración");
        DoubleConsumer reflow = width -> {
            boolean compactState = width < 1_180;
            boolean iconActions = width < 760;
            dashboard.setOverviewCompact(compactState);
            BorderPane.setMargin(generalState, new Insets(0, compactState ? 8 : 44, 0, compactState ? 8 : 44));
            reportBtn.setText(iconActions ? "" : "Reporte en PDF");
            nexusBtn.setText(iconActions ? "" : "Modo Nexus");
            configBtn.setText(iconActions ? "" : "Configuración");
            ContentDisplay display = iconActions ? ContentDisplay.GRAPHIC_ONLY : ContentDisplay.LEFT;
            reportBtn.setContentDisplay(display);
            nexusBtn.setContentDisplay(display);
            configBtn.setContentDisplay(display);
        };
        reflow.accept(0);
        header.widthProperty().addListener((observable, oldWidth, newWidth) -> reflow.accept(newWidth.doubleValue()));
        return header;
    }

    // CONFIG SE CONSTRUYE FRESCA EN CADA APERTURA PARA QUE CANCELAR DESCARTE LOS CAMBIOS SIN GUARDAR
    private void openConfig() {
        if (configNode != null) views.getChildren().remove(configNode);
        configNode = new ConfigView(settings, this::closeConfig, this::saveConfig, this::openIpEditor).node();
        views.getChildren().add(configNode);
        dashNode.setVisible(false);
        dashNode.setManaged(false);
    }

    private void closeConfig() {
        if (configNode != null) {
            views.getChildren().remove(configNode);
            configNode = null;
        }
        dashNode.setVisible(true);
        dashNode.setManaged(true);
    }

    // SELECTOR DE ROL: UN OVERLAY CON DOS OPCIONES (ORQUESTADOR / CLIENTE) SOBRE LA RAIZ
    private void chooseNexusRole() {
        if (nexusMode) return;
        Button orch = new Button("Orquestador");
        orch.setGraphic(icon(I_NETWORK, 14, TEXT));
        orch.getStyleClass().addAll("nx-btn", "nx-btn-accent");
        Button cli = new Button("Cliente");
        cli.setGraphic(icon(I_GLOBE, 14, TEXT));
        cli.getStyleClass().add("nx-btn");
        Button cancel = new Button("Cancelar");
        cancel.getStyleClass().add("nx-btn");
        HBox actions = new HBox(10, orch, cli);
        actions.setAlignment(Pos.CENTER);
        VBox cardBox = new VBox(14, styled("Modo Nexus", "nx-card-title-lg"),
                styled("¿Este equipo reparte la configuración o la recibe?", "nx-sub"), actions, cancel);
        cardBox.getStyleClass().add("nx-card");
        cardBox.setAlignment(Pos.CENTER);
        cardBox.setMaxSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        StackPane overlay = new StackPane(cardBox);
        overlay.getStyleClass().add("nx-overlay");
        Runnable dismiss = () -> root.getChildren().remove(overlay);
        orch.setOnAction(e -> { dismiss.run(); openNexus(true); });
        cli.setOnAction(e -> { dismiss.run(); openNexus(false); });
        cancel.setOnAction(e -> dismiss.run());
        // CLIC EN EL FONDO CIERRA EL SELECTOR; UN CLIC EN LA TARJETA NO LLEGA AQUI
        overlay.setOnMouseClicked(e -> { if (e.getTarget() == overlay) dismiss.run(); });
        root.getChildren().add(overlay);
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
        if (configNode != null) {
            views.getChildren().remove(configNode);
            configNode = null;
        }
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
    private void saveConfig() {
        settings.save();
        dashboard.setPingTarget(settings.pingHost);
        dashboard.setTraceTarget(settings.traceHost);
        dashboard.setResolvers(settings.resolvers);
        // UN RESOLVER BORRADO DEBE DESAPARECER TAMBIEN DEL MODELO: SI NO, SEGUIA SALIENDO EN EL REPORTE PARA SIEMPRE
        Set<String> live = new HashSet<>();
        for (Settings.Resolver r: settings.resolvers) live.add(r.ip());
        health.keySet().retainAll(live);
        restartDns();
        restartPing();
        closeConfig();
    }

    // EL POPUP SOLO RECOLECTA DATOS; CAPTURA Y PRIVACIDAD SE LEEN FUERA DE FX ANTES DE MOSTRARLO.
    private void openIpEditor() {
        openIpEditor(null);
    }

    private void openIpEditor(AdapterFacts.Nic requested) {
        if (bandwidthRunning || configInFlight) {
            showMessage(Alert.AlertType.WARNING, "Configuración de red",
                    bandwidthRunning ? "Espera a que termine la medición de ancho de banda."
                            : "Ya existe una edición o transacción de red en curso.");
            return;
        }
        configInFlight = true;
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
                if (target == null) {
                    configInFlight = false;
                    showMessage(Alert.AlertType.WARNING, "Configuración de red",
                            "El adaptador ya no está disponible o Windows cambió su identidad.");
                    return;
                }
                var request = IpConfigDialog.show(root.getScene() == null ? null : root.getScene().getWindow(),
                        target, privacy);
                if (request.isPresent()) applyIpConfiguration(target, request.get());
                else configInFlight = false;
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
            showMessage(Alert.AlertType.INFORMATION, "Configuración de red", "No hay cambios que aplicar.");
            return;
        }
        if (plan.stream().anyMatch(java.util.Objects::isNull)) {
            configInFlight = false;
            showMessage(Alert.AlertType.ERROR, "Configuración de red",
                    "La solicitud no superó la validación local; no se pidió elevación.");
            return;
        }
        showMessage(Alert.AlertType.WARNING, "Configuración de red",
                "Windows solicitará elevación. Nexus revertirá los cambios si la dirección, gateway o DNS no reaparecen en 20 segundos.");
        pool.submit(() -> {
            try {
                CountDownLatch rehomed = new CountDownLatch(1);
                NetConfig.BatchResult result = NetConfig.applyViaHelper(plan,
                        () -> ThreadTool.sweep().submit(() -> {
                            if (waitForNetwork(target, request)) rehomed.countDown();
                        }), rehomed);
                SystemInfo.Facts facts = SystemInfo.facts();
                refreshTopologyFacts(facts);
                AdapterFacts.Snapshot adapters = AdapterFacts.capture();
                lastAdapters = adapters;
                long adaptersAt = System.currentTimeMillis();
                lastAdaptersAt = adaptersAt;
                Platform.runLater(() -> {
                    if (adapters != null) dashboard.path().updateRoutes(adapters, Iphlp.ifStats(), adaptersAt);
                    showMessage(result.committed() ? Alert.AlertType.INFORMATION : Alert.AlertType.ERROR,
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
            if (snapshot != null) for (AdapterFacts.Nic nic: snapshot.nics())
                if (target.ifGuid().equalsIgnoreCase(nic.guid())) { current = nic; break; }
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
        if (request.addStableV6() && nic.unicastV6().stream().noneMatch(address -> stableV6.equalsIgnoreCase(address.ip())
                && address.prefix() == request.ipv6Prefix() && address.dadState() == 4)) return false;
        if (request.gatewayV6Changed() && !sameIp(request.gatewayV6(), nic.gatewayV6())) return false;
        if (request.dnsChanged()) {
            List<String> active = new ArrayList<>(nic.dnsV4());
            active.addAll(nic.dnsV6());
            if (request.dnsAutomatic()) {
                if (active.isEmpty()) return false;
            } else if (!active.containsAll(request.dns())) {
                return false;
            }
        }
        return true;
    }

    private static boolean sameIp(String first, String second) {
        if (first == null || second == null) return first == second;
        return IpTools.stripZone(first).equalsIgnoreCase(IpTools.stripZone(second));
    }

    private static int ipv6IfIndex(String guid, int fallback) {
        for (IphlpAdapter adapter: Iphlp.adapters())
            if (guid.equalsIgnoreCase(adapter.guid()) && adapter.ipv6IfIndex() > 0) return adapter.ipv6IfIndex();
        return fallback;
    }

    private void pingDevice(DashboardView.DeviceRow device) {
        pool.submit(() -> {
            LanActions.PingResult result = LanActions.ping(device.ipv4(), 1_500);
            String message = result.reachable()
                    ? result.address() + " respondió en " + String.format(java.util.Locale.ROOT, "%.1f ms", result.latencyMs())
                    : result.address() + ": " + result.reason();
            Platform.runLater(() -> showMessage(result.reachable() ? Alert.AlertType.INFORMATION : Alert.AlertType.WARNING,
                    "Ping · " + device.name(), message));
        });
    }

    private void wakeDevice(DashboardView.DeviceRow device) {
        IphlpUnicast local = localNetworkFor(device.ipv4());
        if (local == null) {
            showMessage(Alert.AlertType.WARNING, "Wake-on-LAN",
                    "El dispositivo no pertenece a una red privada directamente conectada.");
            return;
        }
        pool.submit(() -> {
            LanActions.WakeResult result = LanActions.wakeOnLan(device.mac(), local.ip(), local.prefix());
            Platform.runLater(() -> showMessage(result.sent() ? Alert.AlertType.INFORMATION : Alert.AlertType.ERROR,
                    "Wake-on-LAN · " + device.name(), result.reason()
                            + (result.broadcast().isBlank() ? "" : " · " + result.broadcast() + ":9")));
        });
    }

    private void scanDevice(DashboardView.DeviceRow device) {
        if (activePortScan != null && !activePortScan.completion().isDone()) {
            showMessage(Alert.AlertType.WARNING, "Escaneo de puertos", "Ya existe un escaneo activo.");
            return;
        }
        List<PortScanner.Network> networks = onLinkNetworks();
        PortScanner.Scope scope = new PortScanner.Scope(List.of(), networks);
        String invalid = PortScanner.validate(device.ipv4(), scope, PortScanner.MIN_PORT, PortScanner.MAX_PORT);
        if (invalid != null) {
            showMessage(Alert.AlertType.WARNING, "Escaneo de puertos", invalid);
            return;
        }
        Alert confirmation = new Alert(Alert.AlertType.CONFIRMATION);
        styleDialog(confirmation);
        confirmation.setTitle("Escanear 65,535 puertos");
        confirmation.setHeaderText(device.name() + " · " + device.ipv4());
        confirmation.setContentText("El escaneo puede tardar varios minutos. Solo se probará este dispositivo on-link y podrás cancelarlo.");
        ButtonType scan = new ButtonType("Escanear", ButtonBar.ButtonData.OK_DONE);
        confirmation.getButtonTypes().setAll(scan, ButtonType.CANCEL);
        if (confirmation.showAndWait().orElse(ButtonType.CANCEL) != scan) return;
        showPortScan(device, scope);
    }

    private void showPortScan(DashboardView.DeviceRow device, PortScanner.Scope scope) {
        Dialog<Void> dialog = new Dialog<>();
        styleDialog(dialog);
        dialog.setTitle("Puertos · " + device.name());
        dialog.setHeaderText(device.ipv4() + " · TCP 1–65535");
        Label progressText = styled("Iniciando…", "nx-sub");
        ProgressBar progress = new ProgressBar(0);
        progress.setMaxWidth(Double.MAX_VALUE);
        TextArea openPorts = new TextArea();
        openPorts.setEditable(false);
        openPorts.setWrapText(true);
        openPorts.setPromptText("Los puertos abiertos aparecerán aquí");
        openPorts.setPrefRowCount(10);
        VBox body = new VBox(10, progressText, progress, openPorts);
        body.setPrefWidth(520);
        dialog.getDialogPane().setContent(body);
        dialog.getDialogPane().getButtonTypes().add(ButtonType.CANCEL);

        AtomicInteger finished = new AtomicInteger();
        List<Integer> found = java.util.Collections.synchronizedList(new ArrayList<>());
        AtomicReference<PortScanner.Handle> handleRef = new AtomicReference<>();
        PortScanner.Handle handle = portScanner.scan(device.ipv4(), scope, PortScanner.MIN_PORT,
                PortScanner.MAX_PORT, 200, result -> {
                    int done = finished.incrementAndGet();
                    if (result.status() == PortScanner.Status.OPEN) found.add(result.port());
                    if (done % 256 == 0) Platform.runLater(() -> {
                        progress.setProgress(Math.min(1, done / (double) PortScanner.MAX_PORT));
                        progressText.setText(done + " / " + PortScanner.MAX_PORT + " puertos probados");
                        List<Integer> open;
                        synchronized (found) {
                            open = new ArrayList<>(found);
                        }
                        if (!open.isEmpty()) openPorts.setText(open.stream().sorted().map(String::valueOf)
                                .reduce((first, next) -> first + ", " + next).orElse(""));
                    });
                });
        activePortScan = handle;
        handleRef.set(handle);
        dialog.setOnCloseRequest(event -> {
            PortScanner.Handle running = handleRef.get();
            if (running != null && !running.completion().isDone()) running.cancel();
        });
        handle.completion().whenComplete((summary, failure) -> Platform.runLater(() -> {
            activePortScan = null;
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
            Node cancel = dialog.getDialogPane().lookupButton(ButtonType.CANCEL);
            if (cancel instanceof Button button) button.setText("Cerrar");
        }));
        dialog.show();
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

    private void showMessage(Alert.AlertType type, String title, String message) {
        Alert alert = new Alert(type, message, ButtonType.OK);
        styleDialog(alert);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.showAndWait();
    }

    private void styleDialog(Dialog<?> dialog) {
        if (root.getScene() != null) dialog.initOwner(root.getScene().getWindow());
        dialog.getDialogPane().setStyle(Fluent.tokens());
        dialog.getDialogPane().getStylesheets().add(
                MainController.class.getResource("/ui/nexus.css").toExternalForm());
    }

    // ===================== ORQUESTACION DE SONDAS =====================

    private void startProbes() {
        pool.submit(() -> {
            SystemInfo.Facts f = SystemInfo.facts();
            factsLocalV4 = f.localV4();
            factsLocalV6 = IpTools.isGlobalV6(f.localV6()) ? f.localV6() : "";
            factsLinkV6 = f.localV6Link();
            factsGatewayV4 = f.gatewayV4();
            factsHost = f.hostName();
            lastIdentityAt = System.currentTimeMillis();
            Platform.runLater(() -> {
                // IP LOCAL EN 100.64/10 YA IMPLICA CGNAT (CRITERIO a); LA TOPOLOGIA LO CONFIRMA POR LA RUTA ASCENDENTE
                if (IpTools.isCgnat(f.localV4())) dashboard.setCgnat(TopologyUpstream.CgnatCriterion.SHARED_RANGE);
            });
            startDiscovery();
        });
        pool.submit(() -> {
            IdentityProbe.Identity id = IdentityProbe.identity();
            publicAsn = id.asnV4();
            lastIdentity = id;
            lastIdentityAt = System.currentTimeMillis();
            AdapterFacts.Snapshot identityAdapters = AdapterFacts.capture();
            String identityGuid = AdapterHeaderModel.effectiveV4Guid(identityAdapters, Iphlp.ifStats());
            Platform.runLater(() -> {
                dashboard.updateIdentity(id.isp(), id.asnLabel(), id.publicV4(), id.publicV6(), identityGuid);
                dashboard.updateAsnDetail(id.source());
            });
            maybeCgnatByPublic();   // CRITERIO (c): ASN DEL PRIMER PUBLICO vs ASN DE LA IP PUBLICA, AL LLEGAR LA IDENTIDAD
        });
        if (multiWanTask == null) multiWanTask = scheduler.scheduleWithFixedDelay(this::multiWanTick, 0,
                MULTI_WAN_REFRESH_MS, TimeUnit.MILLISECONDS);
        // HAPPY EYEBALLS: REVALIDA CONFIGURACION, EGRESO Y LATENCIAS DE AMBAS FAMILIAS CADA 15 s.
        if (eyeTask == null) eyeTask = scheduler.scheduleWithFixedDelay(this::eyeballsTick, 0,
                HAPPY_EYEBALLS_REFRESH_MS, TimeUnit.MILLISECONDS);
        // ADAPTADORES/RUTAS + TUNEL EN LA RUTA POR DEFECTO + PATH MTU, EN EL POOL DE BARRIDO (NO EN UN TEMPORIZADOR)
        ThreadTool.sweep().submit(() -> {
            AdapterFacts.Snapshot snap = SystemInfo.adapterFacts();
            List<Iphlp.IfStats> ifStats = Iphlp.ifStats();
            lastAdapters = snap;
            lastAdaptersAt = System.currentTimeMillis();
            AdapterFacts.Nic primary = snap.primary();
            factsLocalMac = primary != null ? primary.mac() : "";
            long snapAt = lastAdaptersAt;
            Platform.runLater(() -> dashboard.path().updateRoutes(snap, ifStats, snapAt));
            schedulePmtu(snap, ifStats);
        });
        // LECTURA UNICA DE HARDWARE: NIC ACTIVO, DRIVER, CONTADORES Y RADIO WIFI; MUESTREA ~1s EN EL POOL
        pool.submit(() -> {
            SystemInfo.Hardware hw = SystemInfo.hardware();
            lastHardware = hw;
            lastHardwareAt = System.currentTimeMillis();
            logHardware(hw);
            // INVENTARIO DE DRIVERS FISICOS: DELATA UN NIC INACTIVO CON DRIVER VIEJO (p.ej. REALTEK GbE 2019)
            List<NicHardware.NicDevice> devices = NicHardware.devices();
            int year = Year.now().getValue();
            long hwAt = lastHardwareAt;
            Platform.runLater(() -> {
                dashboard.path().updateNic(hw.primary(), devices, year, hwAt);
                dashboard.path().updateWifi(hw.wifi(), hwAt);
            });
        });
        // INTERFERENCIA: LECTURA UNICA FUERA DEL HILO FX; RootStore PRIMERO Y SU Audit ALIMENTA TlsInspect
        pool.submit(() -> {
            if (bandwidthRunning) return;
            RootStore.Audit roots = RootStore.audit();
            TlsInspect.Verdict tls = TlsInspect.inspect(roots);
            ProxyConfig.ProxyState proxy = ProxyConfig.capture();
            List<NetServices.Service> services = NetServices.services();
            Etw.EtwCapability etw = Etw.probe();
            lastInterference = new Interference(tls, roots, proxy, services, etw);
            lastInterferenceAt = System.currentTimeMillis();
            logInterference(lastInterference);
            Interference snap = lastInterference;
            long itAt = lastInterferenceAt;
            boolean wifi = Wifi.capture().present();
            Platform.runLater(() -> dashboard.itf().updateInterference(snap, wifi, itAt));
        });
        // LA CONEXION WLAN CAMBIA FUERA DE LA RUTA PRIMARIA: SE PUBLICA CADA 5s AUN SI ETHERNET TOMA EL DEFAULT
        if (wifiTask == null) wifiTask = scheduler.scheduleWithFixedDelay(this::wifiTick, 3_000, 5_000, TimeUnit.MILLISECONDS);
        if (lanTask == null) lanTask = scheduler.scheduleAtFixedRate(this::lanTick, 200, 1_000, TimeUnit.MILLISECONDS);
        restartDns();
        restartPing();
    }

    // EL TICK SOLO DESPACHA; LA CARRERA TCP/TLS BLOQUEANTE VIVE EN EL POOL Y NUNCA SE SOLAPA CONSIGO MISMA.
    private void eyeballsTick() {
        if (bandwidthRunning || nexusMode || eyeInFlight) return;
        eyeInFlight = true;
        pool.submit(() -> {
            try {
                AdapterFacts.Nic primary = SystemInfo.adapterFacts().primary();
                boolean hasGlobalV6 = primary != null && primary.hasGlobalV6();
                Eyeballs.Report eye = Eyeballs.run(hasGlobalV6);
                Assessment ds = DualStack.assess(primary, eye);
                long at = System.currentTimeMillis();
                lastEyeballs = eye;
                lastDualStack = ds;
                lastEyeAt = at;
                Platform.runLater(() -> dashboard.path().updateDualStack(ds, eye, at));
            } finally {
                eyeInFlight = false;
            }
        });
    }

    // STUN SE ATA A CADA IPv4 LOCAL; SOLO DOS IP PUBLICAS DISTINTAS CONFIRMAN MULTI-WAN.
    private void multiWanTick() {
        if (bandwidthRunning || nexusMode || multiWanInFlight) return;
        multiWanInFlight = true;
        pool.submit(() -> {
            try {
                MultiWan.Result result = MultiWan.detect();
                String detail = result.conclusive()
                        ? result.exits().isEmpty() ? "Sin interfaces físicas con ruta IPv4 por defecto"
                        : result.exits().stream().map(exit -> exit.interfaceName() + " → " + exit.publicIp()).reduce(
                                (first, next) -> first + " · " + next).orElse("")
                        : "No todas las interfaces con ruta por defecto respondieron por STUN";
                Platform.runLater(() -> dashboard.updateMultiWan(result.detectedCount(), result.conclusive(), detail));
            } finally {
                multiWanInFlight = false;
            }
        });
    }

    // MUESTRA CONTADORES Y VECINOS SIN BLOQUEAR EL PROGRAMADOR; PAUSA EN PRUEBAS DE CARGA Y EN MODO NEXUS
    private void lanTick() {
        if (bandwidthRunning || nexusMode || lanInFlight) return;
        lanInFlight = true;
        pool.submit(() -> {
            try {
                AdapterFacts.Snapshot adapters = AdapterFacts.capture();
                List<Iphlp.IfStats> stats = Iphlp.ifStats();
                long now = System.currentTimeMillis();
                refreshGatewayChecks(adapters, now);
                Iphlp.NeighborSnapshot neighbors = Iphlp.neighborSnapshot();
                Tcpip4199.Poll tcpipEvents = tcpip4199.poll();
                LanAnomalies result = lanMonitor.sample(adapters, stats, Iphlp.interfaces(),
                        neighbors.ok() ? neighbors.neighbors() : null, lastGatewayChecks,
                        Tcpip4199.relevant(tcpipEvents.events(), adapters),
                        System.nanoTime(), now);
                lastLan = result;
                schedulePmtu(adapters, stats);
                boolean publishAdapters = now - lastAdaptersAt >= ADAPTER_UI_REFRESH_MS;
                if (publishAdapters) {
                    lastAdapters = adapters;
                    lastAdaptersAt = now;
                    AdapterFacts.Nic primary = adapters == null ? null : adapters.primary();
                    if (primary != null) factsLocalMac = primary.mac();
                }
                Platform.runLater(() -> {
                    if (publishAdapters) dashboard.path().updateRoutes(adapters, stats, now);
                    dashboard.path().updateLan(result);
                });
            } finally {
                lanInFlight = false;
            }
        });
    }

    // REASIGNA LA FIRMA CUANDO CAMBIA LA RUTA EFECTIVA; UNA MEDICION VIEJA NUNCA SE PUBLICA SOBRE OTRO GUID
    private synchronized void schedulePmtu(AdapterFacts.Snapshot adapters, List<Iphlp.IfStats> stats) {
        String guid = AdapterHeaderModel.effectiveV4Guid(adapters, stats);
        if (!guid.equalsIgnoreCase(observedPmtuGuid)) {
            observedPmtuGuid = guid;
            pmtuGeneration++;
        }
        if (guid.isBlank() || guid.equalsIgnoreCase(lastPmtuGuid) || pmtuInFlight || bandwidthRunning || nexusMode) return;
        long generation = pmtuGeneration;
        pmtuInFlight = true;
        ThreadTool.sweep().submit(() -> {
            try {
                AdapterFacts.Nic owner = null;
                if (adapters != null) for (AdapterFacts.Nic nic: adapters.nics()) {
                    if (guid.equalsIgnoreCase(nic.guid())) {
                        owner = nic;
                        break;
                    }
                }
                if (owner == null) return;
                Pmtu.PathMtu measured = Pmtu.discover(settings.traceHost);
                long measuredAt;
                synchronized (MainController.this) {
                    if (generation != pmtuGeneration || !guid.equalsIgnoreCase(observedPmtuGuid)) return;
                    lastPmtu = measured;
                    lastPmtuAt = System.currentTimeMillis();
                    lastPmtuGuid = guid;
                    measuredAt = lastPmtuAt;
                }
                LOGGER.info(IT, "Path MTU {} = {} ({}) on {}", measured.target(), measured.mtu(), measured.verdict(), owner.friendly());
                AdapterFacts.Nic measuredOwner = owner;
                Platform.runLater(() -> dashboard.path().updatePmtu(measured, measuredOwner.mtuV4(), measuredOwner.mtuV6(),
                        guid, measuredAt));
            } finally {
                pmtuInFlight = false;
            }
        });
    }

    // RESUELVE EN CAPA 2 CADA GATEWAY DE ETHERNET/WIFI EN OTRO TRABAJO: UN ARP CAIDO NO ROMPE LA CADENCIA DE TRAFICO
    private void refreshGatewayChecks(AdapterFacts.Snapshot adapters, long now) {
        if (now >= lastGatewayCheckAt && now - lastGatewayCheckAt < GATEWAY_CHECK_INTERVAL_MS)
            return;
        if (gatewayCheckInFlight) return;
        gatewayCheckInFlight = true;
        pool.submit(() -> {
            try {
                List<LanMonitor.GatewayCheck> checks = new ArrayList<>();
                if (adapters != null) for (AdapterFacts.Nic nic: adapters.nics()) {
                    if (nic == null || !nic.up() || nic.category() != AdapterFacts.Category.ETHERNET
                            && nic.category() != AdapterFacts.Category.WIFI) continue;
                    String gateway = nic.gatewayV4() == null ? "" : nic.gatewayV4().trim();
                    if (gateway.isBlank()) continue;
                    Iphlp.NeighborResolution resolution = Iphlp.resolveNeighbor(nic.ifIndex(), gateway);
                    checks.add(new LanMonitor.GatewayCheck(nic.ifIndex(), gateway, System.currentTimeMillis(), resolution));
                }
                lastGatewayChecks = List.copyOf(checks);
                lastGatewayCheckAt = System.currentTimeMillis();
            } finally {
                gatewayCheckInFlight = false;
            }
        });
    }

    // REFRESCO WIFI INDEPENDIENTE DEL ADAPTADOR PRIMARIO: PUBLICA TAMBIEN LA DESCONEXION PARA NO RETENER SSID/SENAL VIEJOS
    private void wifiTick() {
        if (hardwareInFlight || nexusMode) return;
        hardwareInFlight = true;
        pool.submit(() -> {
            try {
                WifiState wifi = Wifi.capture();
                SystemInfo.Hardware previous = lastHardware;
                lastHardware = new SystemInfo.Hardware(previous == null ? null : previous.primary(), wifi);
                lastHardwareAt = System.currentTimeMillis();
                long hwAt = lastHardwareAt;
                Platform.runLater(() -> dashboard.path().updateWifi(wifi, hwAt));
            } finally {
                hardwareInFlight = false;
            }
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
            LOGGER.info(IT, "WiFi {} bssid={} {} sig={}% rx={}kbps tx={}kbps {}/{} ch={} {} coChannel={} overlap24={} visible={}",
                    l.ssid(), l.bssid(), l.phy(), l.signalPct(), l.rxKbps(), l.txKbps(), l.auth(), l.cipher(),
                    l.channel(), l.band(), w.coChannel(l.channel()), w.overlap24(), w.scan().size());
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

    // DIAGNOSTICO PROFUNDO INICIADO POR EL USUARIO: CORRE FUERA DEL HILO FX Y GUARDA EL RESULTADO.
    // NO SE LLAMA AL ARRANCAR NI EN NINGUN TEMPORIZADOR
    void runDeepDiagnosis() {
        // MISMO CUIDADO QUE EN runBandwidth: FOCO FUERA DEL BOTON ANTES DE DESHABILITARLO PARA NO SALTAR EL SCROLL
        root.requestFocus();
        deepBtn.setDisable(true);
        deepResult.setText("Ejecutando…");
        deepPool.submit(() -> {
            DeepDiagnosis.DeepResult run;
            try {
                run = DeepDiagnosis.run();
            } catch (Throwable t) {
                // submit(Runnable) TRAGA THROWABLES EN EL FutureTask: SIN ESTA GUARDA LA UI QUEDARIA EN "EJECUTANDO…"
                LOGGER.error(IT, "deep diagnosis failed unexpectedly", t);
                run = new DeepDiagnosis.DeepResult(DeepDiagnosis.State.FAILED, false, -1);
            }
            DeepDiagnosis.DeepResult r = run;
            lastDeepDiagnosis = r;
            lastDeepDiagnosisAt = System.currentTimeMillis();
            if (r.dhcp() != null) lanMonitor.updateDhcp(r.dhcp());
            LOGGER.info(IT, "Deep diagnosis: state={} wfpOpened={} code={}", r.state(), r.wfpEngineOpened(), r.wfpCode());
            Platform.runLater(() -> showDeepResult(r));
        });
    }

    // PINTA EL RESULTADO SIN INFERIR: ESTADO + CODIGO OBSERVADO. DECLINED/UNAVAILABLE NO SON ERRORES; FAILED SI LO ES
    private void showDeepResult(DeepDiagnosis.DeepResult r) {
        deepBtn.setDisable(false);
        deepResult.setText("");   // LAS PILDORAS YA CUENTAN EL RESULTADO; LA ETIQUETA SOLO VIVE DURANTE LA CORRIDA
        dashboard.itf().updateDeepDiagnosis(r);
    }

    // DESCUBRIMIENTO LOCAL CADA 15s; fixed-delay EVITA SOLAPAR UN BARRIDO LENTO CON EL SIGUIENTE
    private void startDiscovery() {
        if (discoveryScheduled) return;
        discoveryScheduled = true;
        scheduler.scheduleWithFixedDelay(this::discoverTick, 0, TOPO_LOCAL_REFRESH_MS, TimeUnit.MILLISECONDS);
    }

    private void discoverTick() {
        if (bandwidthRunning || discovering || nexusMode) return;
        discovering = true;
        pool.submit(() -> {
            try {
                boolean changed = refreshTopologyFacts(SystemInfo.facts());
                String local = factsLocalV4, gateway = factsGatewayV4;
                List<TopologySubnet> round = new ArrayList<>();
                Topology.discoverAll(round::add);

                long now = System.currentTimeMillis();
                boolean refreshUpstream = changed || lastTopologyUpstreamAt == 0
                        || now - lastTopologyUpstreamAt >= TOPO_UPSTREAM_REFRESH_MS;
                if (refreshUpstream && !tracing && local != null && !local.isBlank()) {
                    List<String> hops = new ArrayList<>();
                    traceSilent(TOPO_V4_ANCHOR, false, hops);
                    if (!hops.isEmpty()) {
                        List<TopologySubnet> current = new ArrayList<>();
                        TopologyUpstream up = Topology.emitUpstream(local, gateway, hops, current::add);
                        upstreamSubnets = List.copyOf(current);
                        lastTopologyUpstreamAt = now;
                        recordUpstream(up);
                    }
                }
                round.addAll(upstreamSubnets);
                publishTopologyRound(round);
            } finally {
                discovering = false;
            }
        });
    }

    // ACTUALIZA EL ORIGEN DEL RESCAN: LA IP/GATEWAY INICIAL QUEDABA CONGELADA Y SEGUIA BARRENDO LA RED ANTERIOR
    private boolean refreshTopologyFacts(SystemInfo.Facts facts) {
        AdapterFacts.Snapshot adapters = AdapterFacts.capture();
        AdapterFacts.Nic primary = adapters == null ? null : adapters.primary();
        String local = primary == null ? facts.localV4() : primaryLocalV4(primary);
        String gateway = primary == null ? facts.gatewayV4() : primary.gatewayV4();
        if (local == null || local.isBlank()) local = facts.localV4();
        if (gateway == null || gateway.isBlank()) gateway = facts.gatewayV4();
        boolean changed = !same(factsLocalV4, local) || !same(factsGatewayV4, gateway);
        factsLocalV4 = local;
        factsLocalV6 = IpTools.isGlobalV6(facts.localV6()) ? facts.localV6() : "";
        factsLinkV6 = facts.localV6Link();
        factsGatewayV4 = gateway;
        factsLocalMac = primary == null ? factsLocalMac : primary.mac();
        factsHost = facts.hostName();
        if (changed) {
            upstreamSubnets = List.of();
            lastTopologyUpstreamAt = 0;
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
        return a == null ? b == null : a.equals(b);
    }

    // PUBLICA Y RECONCILIA LA MISMA FOTO COMPLETA: NO SE ELIMINA UNA RAMA ANTES DE HABER PUBLICADO TODA LA RONDA NUEVA
    private void publishTopologyRound(List<TopologySubnet> round) {
        Set<String> seen = new HashSet<>();
        for (TopologySubnet subnet: round) {
            addSubnet(subnet);
            seen.add(topologyCidr(subnet));
        }
        Set<String> snapshot = Set.copyOf(seen);
        topology.reconcile(snapshot);
        long expiredBefore = System.currentTimeMillis() - DEVICE_ENRICH_TTL_MS;
        deviceEnrichedAt.entrySet().removeIf(entry -> entry.getValue() < expiredBefore);
        Platform.runLater(() -> dashboard.reconcileSubnets(snapshot));
    }

    // (RE)PROGRAMA LA COMPROBACION DNS: AHORA MISMO Y LUEGO CADA MINUTO
    private void restartDns() {
        if (dnsTask != null) dnsTask.cancel(false);
        dnsGeneration++;
        dnsCycle = 0;
        if (dnsGuardInFlight) dnsGuardPending = true;
        dnsTask = scheduler.scheduleAtFixedRate(this::sampleResolvers, 200, 60_000, TimeUnit.MILLISECONDS);
    }

    // COMPRUEBA CADA RESOLVER CONTRA EL HOSTNAME CONFIGURADO: SUMA EL PING DE SUS REGISTROS Y SACA EL PROMEDIO
    private void sampleResolvers() {
        if (bandwidthRunning || nexusMode) return;
        int timeout = settings.pingTimeoutMs;
        String host = settings.dnsHostname;
        List<String> types = settings.dnsRecords.isEmpty() ? List.of("A") : List.copyOf(settings.dnsRecords);
        List<Settings.Resolver> resolvers = List.copyOf(settings.resolvers);
        for (int i = 0; i < resolvers.size(); i++) {
            String ip = resolvers.get(i).ip();
            pool.submit(() -> {
                DnsAggregate a = DnsCheck.check(ip, host, types, timeout);
                // TODOS FALLAN → ERROR; ALGUNO FALLA → DEGRADADO; TODOS RESPONDEN → OK
                DashboardView.DnsStatus st = a.ok() == 0 ? DashboardView.DnsStatus.ERROR
                        : a.ok() < a.total() ? DashboardView.DnsStatus.DEGRADED
                        : DashboardView.DnsStatus.OK;
                String avg = Text.msOrDash(a.ok() > 0 ? Math.round(a.sumMs() / a.ok()) : -1);
                String dnssec = Text.msOrDash(Math.round(a.dnssecMs()));
                // EMPAREJADO POR IP: UN BARRIDO TARDIO NO ESCRIBE LATENCIA EN LA FILA EQUIVOCADA TRAS EDITAR RESOLVERS
                Platform.runLater(() -> dashboard.updateResolver(ip, avg, dnssec, st));
            });
        }
        // LAS SONDAS CARAS DNSSEC/DoT/DoH CORREN SOLO CADA 5 CICLOS Y AL ARRANCAR
        if (dnsGuardInFlight) return;
        dnsGuardInFlight = true;
        dnsGuardPending = false;
        boolean expensive = dnsCycle++ % 5 == 0;
        long generation = dnsGeneration;
        pool.submit(() -> {
            try {
                guardSweep(host, timeout, resolvers, expensive, generation);
            } finally {
                dnsGuardInFlight = false;
                if (dnsGuardPending && !scheduler.isShutdown()) scheduler.execute(this::sampleResolvers);
            }
        });
    }

    // INSPECCIONA CADA RESOLVER, CONSERVA LAS SEÑALES CARAS ENTRE CICLOS BARATOS Y LOGUEA SOLO CUANDO ALGO CAMBIA
    private void guardSweep(String host, int timeout, List<Settings.Resolver> resolvers, boolean expensive, long generation) {
        if (bandwidthRunning || nexusMode) return;
        List<DnsHealth> measured = DnsGuard.sweep(resolvers, host, expensive, timeout);
        if (generation != dnsGeneration) return;
        List<DnsHealth> batch = new ArrayList<>(resolvers.size());
        for (DnsHealth cur: measured) {
            DnsHealth prev = health.get(cur.ip());
            // EN CICLO BARATO NO SE MIDEN DNSSEC/INTERCEPCION/DoT/DoH: SE ARRASTRAN LOS ULTIMOS VALORES CONOCIDOS
            DnsHealth h = expensive || prev == null ? cur
                    : new DnsHealth(cur.name(), cur.ip(), cur.hijack(), cur.divergent(), prev.dns53Intercepted(),
                            prev.dns53Untrusted(), prev.dnssecValidates(), prev.dnssecEnforces(), prev.dnssecProbed(),
                            prev.dot(), prev.doh(), cur.hostsShadowed(), cur.stamp());
            health.put(cur.ip(), h);
            batch.add(h);
            if (guardChanged(prev, h)) {
                LOGGER.info(IT, "DNS guard {} [{}]: hijack={} divergent={} dns53(intercepted={} untrusted={}) dnssec(probed={} valid={} enforce={}) dot={} doh={} hosts={}",
                        h.name(), h.ip(), h.hijack(), h.divergent(), h.dns53Intercepted(), h.dns53Untrusted(),
                        h.dnssecProbed(), h.dnssecValidates(), h.dnssecEnforces(), h.dot(), h.doh(), h.hostsShadowed());
            }
        }
        // PILDORAS EN UN SOLO runLater CON TODO EL LOTE (COALESCED); LA VISTA LO EMPAREJA POR IP DE RESOLVER
        Platform.runLater(() -> {
            if (generation != dnsGeneration) return;
            dashboard.updateDnsHealth(batch);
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
    private void restartPing() {
        if (pingTask != null) pingTask.cancel(false);
        pingWindow.clear();
        long interval = Math.max(200, settings.pingIntervalMs);
        pingTask = scheduler.scheduleAtFixedRate(this::pingTick, 300, interval, TimeUnit.MILLISECONDS);
    }

    // EL TICK SOLO DESPACHA AL POOL: LA SONDA BLOQUEANTE NUNCA CORRE EN EL PROGRAMADOR. SE SALTA SI LA ANTERIOR SIGUE EN VUELO
    private void pingTick() {
        if (bandwidthRunning || pingInFlight || nexusMode) return;
        pingInFlight = true;
        pool.submit(() -> {
            try {
                samplePing();
            } finally {
                pingInFlight = false;
            }
        });
    }

    // MUESTREO DE LATENCIA: UNA SONDA A LA VEZ (pingInFlight), POR ESO EL DEQUE NO NECESITA SINCRONIZACION
    private void samplePing() {
        int window = Math.max(2, settings.pingCount);
        double rtt;
        try {
            InetAddress target = IpTools.resolve(settings.pingHost, "IPv6".equalsIgnoreCase(settings.pingFamily));
            rtt = IcmpEcho.rtt(target, Math.max(200, settings.pingTimeoutMs));
        } catch (UnknownHostException e) {
            rtt = -1;  // LA FAMILIA PEDIDA NO RESUELVE: CUENTA COMO PERDIDA
        }
        while (pingWindow.size() >= window) pingWindow.removeFirst();
        pingWindow.addLast(rtt);

        int total = pingWindow.size();
        double sum = 0, min = Double.MAX_VALUE, max = 0, last = 0;
        int good = 0;
        for (double v: pingWindow) {
            if (v < 0) continue;
            good++;
            sum += v;
            min = Math.min(min, v);
            max = Math.max(max, v);
            last = v;
        }
        if (total < 2) return;

        double[] series = new double[good];
        int k = 0;
        for (double v: pingWindow) if (v >= 0) series[k++] = v;

        int avg = good == 0 ? 0 : (int) Math.round(sum / good);
        int jitter = good < 2 ? 0 : (int) Math.round((max - min) / 2);
        int loss = (int) Math.round(100.0 * (total - good) / total);
        int lastMs = good == 0 ? 0 : (int) Math.round(last);
        int minMs = good == 0 ? 0 : (int) Math.round(min);
        int maxMs = good == 0 ? 0 : (int) Math.round(max);
        // PUBLICA UNA FOTO INMUTABLE PARA EL REPORTE (series ES NUEVO CADA MUESTREO, NO ALIAS DE pingWindow)
        lastPing = new PingStats(lastMs, minMs, avg, maxMs, jitter, loss, series);
        lastPingAt = System.currentTimeMillis();
        Platform.runLater(() -> dashboard.updatePing(lastMs, minMs, avg, maxMs, jitter, loss, series));
    }

    private void runTrace() {
        // GATE DE EXCLUSIVIDAD: NO SE TRAZA MIENTRAS MIDE EL ANCHO DE BANDA (SU FIN LA DISPARA) NI EN MODO NEXUS
        if (tracing || bandwidthRunning || nexusMode) return;
        tracing = true;
        traceHops.clear();
        dashboard.updateTrace(List.of(), "→ " + settings.traceHost + " · analizando…");
        String host = settings.traceHost;
        boolean ipv6 = "IPv6".equalsIgnoreCase(settings.traceFamily);
        traceV4Mapped = ipv6 && IpTools.isV4Literal(host);
        // v4-EN-v6: tracert -6 CONTRA UNA v4-MAPEADA NO RUTEA; SE HACE -4 REAL Y SE PINTA COMO ::ffff: EN mapHops
        boolean flag6 = ipv6 && !traceV4Mapped;
        // MISMO CUIDADO QUE EN runBandwidth: FOCO FUERA DEL BOTON ANTES DE DESHABILITARLO PARA NO SALTAR EL SCROLL
        root.requestFocus();
        dashboard.traceRefresh.setDisable(true);

        pool.submit(() -> {
            try {
                Traceroute.trace(host, settings.traceMaxHops, settings.traceResolve, flag6, hop -> {
                    traceHops.add(hop);
                    // PUBLICA UNA COPIA INMUTABLE PARA EL REPORTE DESDE EL MISMO HILO QUE AÑADE (SIN CARRERA CON EL FX)
                    lastTrace = List.copyOf(traceHops);
                    lastTraceAt = System.currentTimeMillis();
                    List<String[]> rows = mapHops();
                    Platform.runLater(() -> dashboard.updateTrace(rows, "→ " + host + " · " + rows.size() + " saltos"));
                });
            } catch (IOException | RuntimeException e) {
                LOGGER.warn(IT, "traceroute failed", e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                // SE CONGELAN LOS SALTOS ANTES DE SOLTAR EL GATE: UN RE-CLIC LIMPIA traceHops MIENTRAS SE RECORRIA
                List<String> answered = answeredIps();
                tracing = false;
                Platform.runLater(() -> dashboard.traceRefresh.setDisable(false));
                // LA MISMA TRAZA ALIMENTA LA TOPOLOGIA (UNA SOLA, NO DOS)
                feedTopology(answered);
            }
        });
    }

    // ALIMENTA LA CADENA ASCENDENTE: LA TRAZA v4 DEL USUARIO SI SIRVE (IPv4 A DESTINO PUBLICO) O UNA v4 SILENCIOSA.
    // YA NO SE DIBUJA LA SALIDA PUBLICA, ASI QUE UNA SEGUNDA TRAZA v6 NO APORTA NODOS A LA TOPOLOGIA LOCAL.
    private void feedTopology(List<String> ips) {
        boolean ipv6 = "IPv6".equalsIgnoreCase(settings.traceFamily);
        boolean privateV4 = IpTools.isV4Literal(settings.traceHost) && IpTools.isPrivate(settings.traceHost);
        boolean suitable = !ipv6 && !IpTools.isV6Literal(settings.traceHost) && !privateV4;
        List<String> userV4 = suitable && !ips.isEmpty() ? ips : null;
        pool.submit(() -> {
            List<String> v4 = userV4;
            if (v4 == null) {
                v4 = new ArrayList<>();
                traceSilent(TOPO_V4_ANCHOR, false, v4);
            }
            emitUpstream(v4);
        });
    }

    // TRAZA SILENCIOSA PARA LA TOPOLOGIA: ACUMULA LAS IP DE LOS SALTOS QUE RESPONDIERON, SIN PINTAR NADA EN LA UI
    private void traceSilent(String host, boolean ipv6, List<String> out) {
        try {
            Traceroute.trace(host, 12, false, ipv6, h -> {
                if (h.ok() && h.ip() != null && !h.ip().isBlank()) out.add(h.ip());
            });
        } catch (IllegalStateException | IOException e) {
            LOGGER.debug(IT, "topology traceroute failed", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void emitUpstream(List<String> hopIps) {
        List<TopologySubnet> current = new ArrayList<>();
        TopologyUpstream up = Topology.emitUpstream(factsLocalV4, factsGatewayV4, hopIps, current::add);
        upstreamSubnets = List.copyOf(current);
        lastTopologyUpstreamAt = System.currentTimeMillis();
        recordUpstream(up);
        for (TopologySubnet subnet: current) addSubnet(subnet);
    }

    // RESULTADO DE LA TRAZA, COMPARTIDO POR EL CLICK MANUAL Y EL REFRESCO PERIODICO DE LA TOPOLOGIA
    private void recordUpstream(TopologyUpstream up) {
        egressAsn = up.egressAsn();
        privateLevels = up.privateLevels();
        lastIdentityAt = System.currentTimeMillis();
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
        long mins = (Settings.BW_MIN_INTERVAL_MS - (System.currentTimeMillis() - settings.bwLastRunAt)) / 60_000;
        return "Medido hace poco · siguiente automática en " + Math.max(1, mins / 60) + " h";
    }

    private void runBandwidth() {
        if (measuring || nexusMode) return;
        // PULSAR EL BOTON ES LA ACCION EXPLICITA QUE CONCEDE EL CONSENTIMIENTO; EL SELLO ACOTA LA CADENCIA AUTOMATICA
        settings.bwConsent = true;
        settings.bwLastRunAt = System.currentTimeMillis();
        settings.save();
        measuring = true;
        bandwidthRunning = true;
        // EL FOCO SALE DEL BOTON ANTES DE DESHABILITARLO: SI NO, JAVAFX LO TRAVERSA AL SIGUIENTE CAMPO ENFOCABLE
        // (BAJO EL PLIEGUE) Y EL SCROLLPANE LO REVELA, SALTANDO LA PAGINA
        root.requestFocus();
        dashboard.bwRefresh.setDisable(true);
        dashboard.updateBandwidth(0, false, "DESCARGA", "", "Preparando…");

        Bandwidth.Target target = bandwidthTarget();
        boolean ipv6 = "IPv6".equalsIgnoreCase(settings.bwFamily);
        pool.submit(() -> {
            try {
                runBandwidth(target, ipv6);
            } catch (Throwable t) {
                // SIN ESTA GUARDA UN THROWABLE DEJARIA bandwidthRunning=true PARA SIEMPRE (TODAS LAS SONDAS APAGADAS)
                LOGGER.error(IT, "bandwidth run failed unexpectedly", t);
                Platform.runLater(() -> {
                    dashboard.updateBandwidth(0, false, "ERROR", "", "Error");
                    dashboard.bwRefresh.setDisable(false);
                });
                onBandwidthDone();
            }
        });
    }

    // CUERPO DE LA MEDICION (FUERA DEL HILO FX): BUFFERBLOAT + CARGA; LOS CALLBACKS LIBERAN EL GATE VIA onBandwidthDone
    private void runBandwidth(Bandwidth.Target target, boolean ipv6) {
        // BUFFERBLOAT: MUESTREA LATENCIA BAJO CARGA DENTRO DE LA VENTANA EXCLUSIVA
        Bufferbloat bloat = Bufferbloat.forAnchor(factsGatewayV4);
        bloat.start();
        // LINEA BASE EN REPOSO ANTES DE LANZAR LA CARGA
        try {
            Thread.sleep(Bufferbloat.BASELINE_MS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        Bandwidth.run(new Bandwidth.Listener() {
            @Override
            public void phase(boolean upload) {
                bloat.phase(upload ? Bufferbloat.Phase.UPLOAD : Bufferbloat.Phase.DOWNLOAD);
                Platform.runLater(() -> dashboard.updateBandwidthPhase(upload,
                        upload ? "SUBIDA" : "DESCARGA", upload ? "Midiendo subida…" : "Midiendo descarga…"));
            }

            @Override
            public void progress(boolean upload, double mbps) {
                bloat.phase(upload ? Bufferbloat.Phase.UPLOAD : Bufferbloat.Phase.DOWNLOAD);
                // LATENCIA BAJO CARGA EN VIVO: LA ULTIMA MUESTRA DEL MUESTREADOR DE BUFFERBLOAT (VACIO SIN ICMP)
                int rtt = bloat.lastMs();
                String ping = rtt >= 0 ? "ping " + rtt + " ms" : "";
                Platform.runLater(() -> dashboard.updateBandwidth(mbps, upload, upload ? "SUBIDA" : "DESCARGA",
                        ping, upload ? "Midiendo subida…" : "Midiendo descarga…"));
            }

            @Override
            public void settle(boolean upload, boolean nextPhase) {
                bloat.phase(Bufferbloat.Phase.TRANSITION);
                if (!nextPhase) {
                    Platform.runLater(() -> dashboard.transitionBandwidthToZero(upload, false, null));
                    return;
                }
                CountDownLatch settled = new CountDownLatch(1);
                Platform.runLater(() -> dashboard.transitionBandwidthToZero(upload, true, settled::countDown));
                try {
                    settled.await(GAUGE_SETTLE_TIMEOUT_MS, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            @Override
            public void finished(double dl, double ul, double jitter) {
                BufferbloatResult r = bloat.finish();
                lastBloat = r;
                lastBloatAt = System.currentTimeMillis();
                // RETIENE EL RESULTADO DE ANCHO DE BANDA (ANTES SE PINTABA Y SE DESCARTABA)
                lastBandwidth = new BandwidthResult(dl, ul, jitter, true, "");
                lastBandwidthAt = System.currentTimeMillis();
                LOGGER.info(IT, "Bufferbloat {} baseline={}ms downBloat={}ms upBloat={}ms p95Down={}ms p95Up={}ms upload={}",
                        r.grade(), r.baselineMs(), r.downBloatMs(), r.upBloatMs(), r.p95Down(), r.p95Up(), r.upPresent());
                Platform.runLater(() -> {
                    // LA AGUJA YA VUELVE A CERO AL CERRAR LA FASE; LOS PROMEDIOS PERMANECEN EN LA FILA DE RESULTADOS
                    boolean showUpload = ul > 0;
                    dashboard.updateBandwidth(0, showUpload, "COMPLETADO", "", "Completado");
                    dashboard.setBandwidthResults(Text.rateLine(dl), Text.rateLine(ul), Math.round(jitter) + " ms");
                    // BUFFERBLOAT: REPOSO, p95 Y VEREDICTO VIVEN AHORA EN LA FILA DE STATS DEL ANCHO DE BANDA
                    dashboard.updateBufferbloat(r);
                    dashboard.bwRefresh.setDisable(false);
                });
                onBandwidthDone();
            }

            @Override
            public void failed(String reason) {
                BufferbloatResult r = bloat.finish();   // DETIENE EL MUESTREADOR LIMPIAMENTE AUNQUE LA PRUEBA ABORTE
                lastBloat = r;
                lastBloatAt = System.currentTimeMillis();
                // ESTADO FALLIDO HONESTO: SIN VELOCIDADES (NaN -> null EN EL JSON), CON EL MOTIVO
                lastBandwidth = new BandwidthResult(Double.NaN, Double.NaN, Double.NaN, false, reason);
                lastBandwidthAt = System.currentTimeMillis();
                Platform.runLater(() -> {
                    dashboard.updateBandwidth(0, false, "ERROR", "", "Error");
                    dashboard.updateBufferbloat(r);
                    dashboard.bwRefresh.setDisable(false);
                });
                onBandwidthDone();
            }
        }, target, settings.bwDurationSec, ipv6);
    }

    // FIN DEL ANCHO DE BANDA: LIBERA EL GATE Y, LA PRIMERA VEZ, DISPARA LA PRIMERA RONDA DE TODO LO DEMAS
    private void onBandwidthDone() {
        measuring = false;
        bandwidthRunning = false;
        if (!started) {
            started = true;
            startProbes();
            // runTrace TOCA NODOS AL ARRANCAR Y AQUI VENIMOS DEL POOL DE ANCHO DE BANDA, NO DEL HILO FX
            Platform.runLater(this::runTrace);
        }
    }

    // TRADUCE EL SERVIDOR ELEGIDO A UN OBJETIVO: iperf3 DE DATAPACKET O EL PERSONALIZADO (HTTP / iPerf)
    private Bandwidth.Target bandwidthTarget() {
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
    private void addSubnet(TopologySubnet s) {
        List<DashboardView.DeviceRow> rows = new ArrayList<>();
        for (TopologyHost h: s.hosts()) rows.add(hostRow(h, h.router() ? s.label() : null));
        // LA RUTA ASCENDENTE NO TIENE CIDR REAL: SE MUESTRA LA ETIQUETA (LOS SALTOS CGNAT YA VIENEN NUMERADOS DE emitUpstream)
        String label = s.label();
        String cidr = topologyCidr(s);
        String glyph = subnetGlyph(s.kind());
        Platform.runLater(() -> dashboard.upsertSubnet(cidr, label, glyph, s.kind(), s.layout(), s.order(), rows));
        // RETENCION DEL MODELO: MISMAS SEMILLAS QUE ALIMENTAN LA UI, PARA QUE EL REPORTE NO RASPE EL DASHBOARD
        List<TopoSeed> seeds = new ArrayList<>(s.hosts().size());
        for (TopologyHost h: s.hosts()) {
            String mac = h.mac() == null || h.mac().isBlank() ? "" : h.mac();
            seeds.add(new TopoSeed(h.ip(), mac, h.router(), DeviceKind.classify(null, null, h.router()).label(),
                    h.v6(), h.v6Local()));
        }
        topology.upsert(cidr, label, glyph, s.kind(), s.layout(), s.order(), seeds);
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
        for (TopologyHost h: due) {
            enrich.submit(() -> {
                try {
                    String vendor = h.mac() == null || h.mac().isBlank() ? null : Oui.vendor(h.mac());
                    String host = SystemInfo.reverseName(h.ip());
                    // NOMBRE ANUNCIADO EN LA LAN (NBNS/mDNS), DISTINTO DEL PTR: "" SI EL HOST CALLA
                    String announced = LanName.of(h.ip());
                    if (vendor == null && host == null && announced.isEmpty()) return;
                    DeviceKind kind = DeviceKind.classify(vendor, host, h.router());
                    String name = h.router() && s.label() != null && !s.label().isBlank() ? s.label()
                            : host != null ? host : h.ip();
                    // MISMA FUSION QUE LA UI, RETENIDA EN EL MODELO PARA EL REPORTE
                    String mac = h.mac() == null ? "" : h.mac();
                    topology.enrich(cidr, h.ip(), mac, name, kind.label(), vendor, announced);
                    batch.add(new DashboardView.DeviceFacts(h.ip(), mac, Fluent.glyphFor(kind),
                            h.router() ? ACCENT_300 : N300, name, kind.label(), vendor != null ? vendor : "—", announced));
                } finally {
                    pending.countDown();
                }
            });
        }
        // UN HILO DE ENRIQUECIMIENTO ESPERA AL LOTE Y PINTA UNA SOLA VEZ; EL PLAZO EVITA COLGARSE SI UN PTR SE ETERNIZA
        enrich.submit(() -> {
            try {
                pending.await(ENRICH_BATCH_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            List<DashboardView.DeviceFacts> done = List.copyOf(batch);
            if (!done.isEmpty()) Platform.runLater(() -> dashboard.updateDeviceRows(cidr, done));
        });
    }

    private static String topologyCidr(TopologySubnet subnet) {
        return subnet.cidr() == null || subnet.cidr().isBlank() ? subnet.label() : subnet.cidr();
    }

    private DashboardView.DeviceRow hostRow(TopologyHost h, String routerName) {
        // EL PROPIO EQUIPO QUE ESCANEA NO TIENE ENTRADA ARP DE SI MISMO: SE RELLENA CON SUS DATOS (MAC ACTIVO, NOMBRE, OUI)
        boolean self = h.ip().equals(factsLocalV4);
        String hmac = h.mac() == null || h.mac().isBlank() ? "" : h.mac();
        if (self && hmac.isEmpty() && factsLocalMac != null) hmac = factsLocalMac;
        String vendor = !hmac.isBlank() ? Oui.vendor(hmac) : null;
        String name = routerName != null && !routerName.isBlank() ? routerName
                : self && factsHost != null && !factsHost.isBlank() ? factsHost : h.ip();
        String hostname = self && factsHost != null ? factsHost : "";
        DeviceKind kind = DeviceKind.classify(vendor, self ? name : null, h.router());
        String v6 = self && factsLocalV6 != null && !factsLocalV6.isBlank() ? factsLocalV6
                : h.v6().isBlank() ? "—" : h.v6();
        String v6Local = self && factsLinkV6 != null && !factsLinkV6.isBlank() ? factsLinkV6
                : h.v6Local().isBlank() ? "—" : h.v6Local();
        return new DashboardView.DeviceRow(Fluent.glyphFor(kind), h.router() ? ACCENT_300 : N300, name, kind.label(),
                vendor == null || vendor.isBlank() ? "—" : vendor, h.ip(), v6, v6Local,
                hmac.isBlank() ? "—" : hmac, "Conectado", GREEN, hostname);
    }

    private static String subnetGlyph(Topology.Kind kind) {
        return switch (kind) {
            case PRIMARY_DHCP -> I_NETWORK;
            case SECONDARY_ROUTER, UPSTREAM_ROUTER -> I_ROUTE;
            case ONT -> I_NETWORK;
        };
    }

    private List<String[]> mapHops() {
        List<String[]> rows = new ArrayList<>();
        for (Traceroute.Hop h: traceHops) {
            // EN MODO v4-EN-v6, LOS SALTOS v4 SE MUESTRAN COMO ::ffff:a.b.c.d PARA REFLEJAR EL MODO
            String ip = h.ip();
            if (h.ok() && traceV4Mapped && IpTools.isV4Literal(ip)) ip = "::ffff:" + ip;
            rows.add(new String[]{
                    Integer.toString(h.n()), h.ok() ? GREEN : N600,
                    h.ok() ? ip : "· · ·", h.ok() ? h.host() : "sin respuesta", h.ms()});
        }
        return rows;
    }
}
