package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.component.Bandwidth;
import mx.nexus.diagnosis.component.Bufferbloat;
import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.HotVisor;
import mx.nexus.diagnosis.component.LanActions;
import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.component.PortScanner;
import mx.nexus.diagnosis.component.ServiceProbe;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.data.Asn;
import mx.nexus.diagnosis.data.BandwidthResult;
import mx.nexus.diagnosis.data.BufferbloatResult;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.DnsAggregate;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.PingStats;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.helper.Elevated;
import mx.nexus.diagnosis.helper.HelperProtocol;
import mx.nexus.diagnosis.component.Diagnostics;
import mx.nexus.diagnosis.orchestrator.Monitoring;
import mx.nexus.diagnosis.orchestrator.NetworkDiagnosis;
import mx.nexus.diagnosis.orchestrator.Orchestrator;
import mx.nexus.diagnosis.orchestrator.Orchestrator.Exclusive;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.boot.Installation;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.report.*;
import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.components.FxmlView;
import mx.nexus.diagnosis.ui.components.TraceMode;
import mx.nexus.diagnosis.ui.components.SecurityPane;
import mx.nexus.diagnosis.ui.dialogs.AdapterDriverDialog;
import mx.nexus.diagnosis.ui.dialogs.EventLogDialog;
import mx.nexus.diagnosis.ui.dialogs.IpConfigDialog;
import mx.nexus.diagnosis.ui.dialogs.SettingsDialog;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.TraceRow;
import mx.nexus.diagnosis.ui.screens.LoadTestScreen;
import mx.nexus.diagnosis.ui.components.DeviceTable;
import mx.nexus.diagnosis.nativebridge.*;
import mx.nexus.diagnosis.data.Device;
import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.*;
import javafx.scene.Node;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH;
import static mx.nexus.diagnosis.config.NexusConfig.BANDWIDTH_TIMING;
import static mx.nexus.diagnosis.config.NexusConfig.DNS;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.config.NexusConfig.PING;
import static mx.nexus.diagnosis.config.NexusConfig.TRACE;
import static mx.nexus.diagnosis.config.NexusConfig.VPN;
import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.NexusDiagnosis.SMOKE;
import static mx.nexus.diagnosis.ui.components.Components.*;

// CONTROLADOR RAIZ: ARMA EL MARCO DE VENTANA, ALTERNA DASHBOARD/CONFIGURACION Y ATIENDE LAS ACCIONES DEL USUARIO. EL
// DIAGNOSTICO CONTINUO VIVE EN Monitoring Y ENTREGA CADA RESULTADO A ESTA VISTA EN EL HILO DE JAVAFX.
public final class DiagnosisController {
    private static final Marker IT = MarkerManager.getMarker(DiagnosisController.class.getSimpleName());
    private static final long GAUGE_SETTLE_TIMEOUT_MS = 2_000L;
    // UNA SOLA TRANSACCION DEL CONTROLADOR A LA VEZ ENTRE GUI Y MCP, CON LA ESPERA DE CONFIRMACION ACOTADA
    private static final Semaphore ADAPTER_APPLY = new Semaphore(1);
    private static final long ADAPTER_APPLY_MS = 90_000;

    private final FxmlView window = new FxmlView("/ui/screens/application.fxml");
    private final StackPane root = window.root();
    private EventLogDialog eventView;
    private Button eventsBtn;

    private final StackPane views = window.node("screenHost");
    private final Region bar;
    private final DashboardScreen dashboard;
    private final Node dashNode;
    private final Monitoring monitoring;
    private final Orchestrator orchestrator;
    private Runnable configClose;
    private Node toolNode;
    private Runnable toolStop;
    private Object modeController;
    private String activeMode = "diagnosis";
    private Label deepResult;
    private Future<?> driverInventory;
    private long driverGeneration;
    // HILO VIRTUAL DEDICADO: INTERRUMPIRLO CIERRA AL INSTANTE EL SOCKET DE CONTROL iperf3 BLOQUEADO; SUS FLUJOS Y EL
    // MUESTREADOR DE BUFFERBLOAT SI SON HILOS DE PLATAFORMA PROPIOS
    private Thread bandwidthWorker;
    // CADA GUARDADO PROGRAMA SU COMPROBACION; SOLO LA DEL ULTIMO CAMBIO PUEDE AVISAR
    private volatile long saveGeneration;
    private boolean activated;
    private volatile boolean closed;
    // RESULTADOS DE LAS ACCIONES DEL USUARIO PARA EL REPORTE: ANCHO DE BANDA, BUFFERBLOAT Y PUERTOS
    private volatile BufferbloatResult lastBloat;
    private volatile BandwidthResult lastBandwidth;
    private volatile long lastBloatAt, lastBandwidthAt;
    private final DashboardScreen.DeviceActions deviceActions;
    private final PortScanner portScanner = new PortScanner();
    private volatile PortScanner.Handle activePortScan;
    private volatile PortScanner.Summary lastPortScan;
    private volatile List<Integer> lastOpenPorts = List.of();
    private volatile long lastPortScanAt;
    private volatile boolean configInFlight;
    private boolean testAdapterPending;
    private Adapter pendingTestAdapter;

    public DiagnosisController() {
        this((config, ipv6, progress) -> Traceroute.path(config.host, config.maxHops, config.resolve, ipv6, -1, progress));
    }

    DiagnosisController(Monitoring.Trace trace) {
        // CUERPO: PANTALLA DE DIAGNÓSTICO Y SUS ACCIONES
        dashboard = new DashboardScreen();
        monitoring = new Monitoring(new MonitorView(), Objects.requireNonNull(trace));
        orchestrator = monitoring.orchestrator();
        dashboard.testAdapterAction(this::selectTestAdapter);
        dashboard.ipEditAction(this::openIpEditor);
        dashboard.adapterActions(nic -> openAdapterDriver(nic, true), nic -> openAdapterDriver(nic, false));
        dashboard.security().rootsAction(audit -> SecurityPane.showRoots(root, audit));
        deepResult = dashboard.security().deepProgress();
        deviceActions = new DashboardScreen.DeviceActions() {
            @Override
            public void portal(String connection, Device device, String url) {
                URI target = URI.create(url);
                int port = target.getPort() > 0 ? target.getPort() : "https".equals(target.getScheme()) ? 443 : 80;
                Ip address = device.ip();
                if (!url.equals(ServiceProbe.portal(address, port))) return;
                Adapter.Snapshot adapters = AdapterFacts.capture();
                int scope = Segment.interfaceIndex(connection);
                int expected = adapters.nics().stream().filter(nic -> nic.ifIndex() == scope)
                        .mapToInt(nic -> address.v6() ? nic.ipv6IfIndex() : nic.ifIndex()).findFirst().orElse(-1);
                int actual = AdapterFacts.routeIfIndex(adapters, address, -1);
                if (expected >= 0 && actual >= 0 && expected != actual) {
                    String route = adapters.nics().stream().filter(nic -> nic.ifIndex() == actual || nic.ipv6IfIndex() == actual).map(Adapter::friendly).findFirst().orElse("otra interfaz");
                    Components.message(root, I_GLOBE, State.AMBER, "Ruta del portal",
                            "Windows dirige " + address + " por " + route + ". Usa una dirección del dispositivo alcanzable por la conexión seleccionada.");
                    return;
                }
                try {
                    // explorer.exe DEL SISTEMA ENTREGA LA URL AL SHELL SIN ELEVAR: LA PAGINA DEL EQUIPO NO ABRE UN NAVEGADOR ADMIN
                    File system = UserFolders.system();
                    if (system == null) throw new IOException("Windows System32 folder is unavailable");
                    WinTools.process(system.getParent() + "\\explorer.exe", target.toASCIIString()).start();
                } catch (IOException error) {
                    LOGGER.warn(IT, "Portal launch failed for {}", target, error);
                    Components.message(root, I_GLOBE, State.AMBER, "Abrir portal", "Windows no pudo abrir el navegador para " + target);
                }
            }

            @Override
            public void ping(String connection, Device device, Ip address) {
                pingDevice(connection, address);
            }

            @Override
            public void wake(String connection, Device device) {
                wakeDevice(connection, device);
            }

            @Override
            public void scan(String connection, Device device) {
                scanDevice(connection, device);
            }
        };
        dashboard.deviceActions(deviceActions);
        dashNode = dashboard.node();
        views.getChildren().add(dashNode);

        // CABECERA: NAVEGACIÓN Y AVISOS DEL DIAGNÓSTICO
        bar = titleBar();
        VBox frame = window.node("frame");
        frame.getChildren().addFirst(bar);

        // ACTUALIZACIÓN: EVENTOS Y SONDAS COMPARTEN EL CICLO DE VIDA DE LA VENTANA
        // UNA Timeline INFINITA MANTENDRÍA LOS PULSOS DE JAVAFX A 60 Hz; EL HILO LIGERO SOLO DESPIERTA CADA 500 ms
        orchestrator.every(500, () -> Platform.runLater(() -> {
            if (closed) return;
            boolean paused = orchestrator.exclusive();
            if (!paused) monitoring.events().log().settle(System.currentTimeMillis());
            if (eventView != null && eventView.showing()) eventView.refresh(monitoring.events().log(), paused);
        }));

        dashboard.pingTarget(PING.host);
        dashboard.traceTarget(TRACE.host);
        dashboard.traceRefresh.setOnAction(e -> monitoring.runTrace());
        dashboard.traceModeAction(mode -> monitoring.hotVisor(mode == TraceMode.HOT_VISOR));
        dashboard.bwRefresh.setOnAction(e -> runBandwidth());
        dashboard.bwCancel.setOnAction(e -> cancelBandwidth());

        LOGGER.info(IT, "Dashboard UI built");
    }

    // LA VENTANA YA ES VISIBLE ANTES DE ENCOLAR INVENTARIO, TRÁFICO O DIÁLOGOS DE SOPORTE.
    public void start() {
        if (closed || activated) return;
        activated = true;

        // LA PRUEBA SATURA EL ENLACE CONTRA UN SERVIDOR PUBLICO AJENO: SOLO CORRE CUANDO EL USUARIO O MCP LA PIDEN
        dashboard.updateBandwidth(0, false, "SIN MEDIR", "", "Pulsa ↻ para medir (usa un servidor de terceros)");
        if (!SMOKE) monitoring.start();

        // ATAJO DE VERIFICACION / SOPORTE
        String requestedView = Installation.env("NEXUS_VIEW");
        if ("config".equalsIgnoreCase(requestedView)) openConfig();
        else if ("events".equalsIgnoreCase(requestedView)) openEvents();
        else if ("load-test".equalsIgnoreCase(requestedView)) openLoadTest();
        else if ("security".equalsIgnoreCase(requestedView)) dashboard.view(DashboardScreen.View.SECURITY);
    }

    public StackPane node() {
        return root;
    }

    // CIERRE DETERMINISTA: POPUPS Y HERRAMIENTA, ESCANEO DE PUERTOS Y DESPUES EL DIAGNOSTICO CONTINUO CON SU ESPERA ACOTADA
    public void close() {
        Thread worker = bandwidthWorker;
        if (worker != null) worker.interrupt();
        if (closed) return;
        closed = true;
        dismissPopups(root);
        dashboard.close();
        Runnable stop = toolStop;
        toolStop = null;
        if (stop != null) stop.run();
        PortScanner.Handle scan = activePortScan;
        if (scan != null) scan.cancel();
        portScanner.close();
        driverGeneration++;
        monitoring.close();
    }

    /** Arranca el diagnóstico profundo, que corre periódicamente en el proceso elevado. */
    public void startDeepDiagnosis() {
        monitoring.startDeep();
    }

    // REUNE LOS RESULTADOS Y DELEGA EN EL COLECTOR; NO SONDEA NI TOCA NODOS FX. LA EXPORTACION LO INVOCA FUERA DEL HILO FX
    public DiagnosisReport buildReport() {
        PortScanner.Summary portScan;
        List<Integer> openPorts;
        long portScanAt;
        synchronized (portScanner) {
            portScan = lastPortScan;
            openPorts = List.copyOf(lastOpenPorts);
            portScanAt = lastPortScanAt;
        }
        return ReportCollector.collect(monitoring.report(lastBandwidth, lastBandwidthAt, lastBloat, lastBloatAt,
                portScan, openPorts, portScanAt));
    }

    // EXPORTA EL REPORTE A PDF: EL DIALOGO DE GUARDADO VA EN EL HILO FX Y LA GENERACION/ESCRITURA EN UN TRABAJO PESADO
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
        orchestrator.run("PDF report", () -> {
            try {
                byte[] pdf = new PdfReportRenderer().render(buildReport());
                Files.write(target.toPath(), pdf);
                LOGGER.info(IT, "PDF report written to {} ({} bytes)", target, pdf.length);
            } catch (IOException e) {
                LOGGER.warn(IT, "PDF report export failed", e);
            } finally {
                Platform.runLater(() -> btn.setDisable(false));
            }
        });
    }

    // BARRA DE TITULO: SELECTOR RED | SEGURIDAD Y ESTADO GENERAL A LA IZQUIERDA, HERRAMIENTAS A LA DERECHA
    private Region titleBar() {
        Button nexusBtn = iconButton(nexusLogo(), "Herramientas NeXus", this::chooseTool);
        nexusBtn.setId("nexus-tools-button");
        eventsBtn = iconButton(I_STREAM, "Registro de eventos", this::openEvents);
        eventsBtn.setId("event-log-button");
        Button configBtn = iconButton(I_SETTING, "Configuración", this::openConfig);
        configBtn.setId("config-button");
        HBox header = toolbar(dashboard.header(), nexusBtn, eventsBtn, configBtn);
        header.widthProperty().addListener((observable, oldWidth, newWidth) ->
                dashboard.overviewCompact(newWidth.doubleValue() < 800));
        return header;
    }

    /** Vista visible del diagnóstico: network o security. */
    public String view() {
        return dashboard.view().name().toLowerCase(Locale.ROOT);
    }

    /** Cambia la vista del diagnóstico; acepta network o security. */
    public void view(String name) {
        dashboard.view(DashboardScreen.View.valueOf(name.toUpperCase(Locale.ROOT)));
    }

    private void openEvents() {
        if (eventView != null && eventView.showing()) return;
        eventView = new EventLogDialog(root, this::exportReport);
        eventView.refresh(monitoring.events().log(), orchestrator.exclusive());
    }

    // CONFIG SE CONSTRUYE FRESCA EN CADA APERTURA PARA QUE CANCELAR DESCARTE LOS CAMBIOS SIN GUARDAR
    private void openConfig() {
        if (configClose != null) return;
        // SettingsDialog ENTREGA UN BORRADOR COMPLETO; AQUI SE PERSISTE Y SE APLICA EN CALIENTE
        var dialog = dialog(root, new SettingsDialog(Draft.current(), draft -> {
            try {
                configure(draft, true);
            } catch (IllegalArgumentException | IllegalStateException failure) {
                message(root, I_SETTING, State.BAD, "Configuración", failure.getMessage());
            }
        }, this::openIpEditor).node(),
                1100, 780, () -> configClose = null);
        dialog.panel().getParent().setId("config-overlay");
        configClose = dialog.dismiss();
    }

    // POPUP DE HERRAMIENTAS DE RED LOCAL SOBRE LA RAIZ
    private void chooseTool() {
        if (orchestrator.exclusive(Exclusive.TOOL)) return;
        FxmlView tools = new FxmlView("/ui/dialogs/tools.fxml");
        Button loadTest = tools.node("loadTest");
        loadTest.setGraphic(icon(I_NETWORK, 18, Tone.TEXT));
        Runnable dismiss = dialog(root, I_NETWORK, "Herramientas NeXus", "Utilidades para probar y estresar la red local",
                tools.root(), 460, 240, () -> {}, button("Cancelar", null, false)).dismiss();
        loadTest.setOnAction(e -> { dismiss.run(); openLoadTest(); });
        loadTest.requestFocus();
    }

    private void openLoadTest() {
        LoadTestScreen screen = new LoadTestScreen(monitoring.diagnosis(), orchestrator, new DeviceTable.Actions() {
            public void portal(String connection, Device device, String url) { deviceActions.portal(connection, device, url); }
            public void wake(String connection, Device device) { deviceActions.wake(connection, device); }
            public void scan(String connection, Device device) { deviceActions.scan(connection, device); }
            public void ping(String connection, Device device, Ip address) {}
        }, this::closeTool);
        showTool(screen.node(), screen::close);
        modeController = screen;
        activeMode = "load";
    }

    // PAUSA EL DIAGNOSTICO Y OCULTA EL DASHBOARD Y LA BARRA DE TITULO MIENTRAS DURA LA HERRAMIENTA
    private void showTool(Node created, Runnable stop) {
        if (configClose != null) configClose.run();
        if (orchestrator.exclusive(Exclusive.BANDWIDTH)) cancelBandwidth();
        monitoring.exclusive(Exclusive.TOOL, true);
        if (toolStop != null) toolStop.run();
        if (toolNode != null) views.getChildren().remove(toolNode);
        toolStop = stop;
        toolNode = created;
        views.getChildren().add(toolNode);
        show(dashNode, false);
        show(bar, false);
    }

    // LIBERA LA HERRAMIENTA, REANUDA EL DIAGNOSTICO Y VUELVE AL DASHBOARD
    private void closeTool() {
        Runnable stop = toolStop;
        toolStop = null;
        if (stop != null) stop.run();
        if (toolNode != null) {
            views.getChildren().remove(toolNode);
            toolNode = null;
        }
        activeMode = "diagnosis";
        modeController = null;
        show(dashNode, true);
        show(bar, true);
        monitoring.exclusive(Exclusive.TOOL, false);
    }

    /**
     * Valida y aplica un borrador completo; con persist waterconfig lo guarda en settings.toml y, si tras su ventana de
     * escritura sigue pendiente, la interfaz avisa que el cambio solo dura esta sesión.
     */
    public void configure(Draft draft, boolean persist) {
        monitoring.configure(draft, persist);
        if (persist && !closed) {
            long generation = ++saveGeneration;
            // waterconfig ESCRIBE EN SU HILO; SI EL CAMBIO SIGUE PENDIENTE TRAS SU TICK, settings.toml NO SE PUDO GUARDAR
            orchestrator.after(NexusConfig.SAVE_WINDOW_MS, () -> {
                if (generation == saveGeneration && !NexusConfig.saved()) Platform.runLater(() -> {
                    if (!closed) message(root, I_SETTING, State.BAD, "Configuración",
                            "No se pudo guardar settings.toml; los cambios se aplicaron solo en esta sesión.");
                });
            });
        }
        dashboard.traceTarget(TRACE.host);
        dashboard.resolvers(DNS.resolvers);
        if (configClose != null) configClose.run();
    }

    // EL POPUP SOLO RECOLECTA DATOS; CAPTURA Y PRIVACIDAD SE LEEN FUERA DE FX ANTES DE MOSTRARLO.
    private void openIpEditor() {
        openIpEditor(null);
    }

    // EL INVENTARIO DEL DRIVER ES INDEPENDIENTE DE LAS SONDAS; CANCELAR DESCARTA SU RESPUESTA TARDIA.
    private void openAdapterDriver(Adapter nic, boolean edit) {
        if (closed) return;
        if (configInFlight || edit && orchestrator.exclusive(Exclusive.BANDWIDTH)) {
            message(root, edit ? I_SETTING : I_STREAM, State.AMBER, "Adaptador",
                    configInFlight ? "Ya existe una edición o consulta de red en curso."
                            : "Espera a que termine la medición de ancho de banda.");
            return;
        }
        Adapter.Target target = new Adapter.Target(nic.ifIndex() > 0 ? nic.ifIndex() : nic.ipv6IfIndex(), nic.guid());
        if (!NetConfig.validTarget(target)) {
            message(root, edit ? I_SETTING : I_STREAM, State.NEUTRAL, "Adaptador", "Windows no proporcionó una identidad válida para consultar este adaptador.");
            return;
        }
        configInFlight = true;
        long generation = ++driverGeneration;
        FxmlView loading = new FxmlView("/ui/dialogs/task-progress.fxml");
        loading.<Label>node("message").setText("Leyendo las propiedades y los valores publicados por Windows…");
        var dialog = dialog(root, edit ? I_SETTING : I_STREAM, edit ? "Ajustes del adaptador" : "Informe del adaptador",
                nic.friendly(), loading.root(), 560, 240, () -> {
                    if (driverGeneration != generation) return;
                    driverGeneration++;
                    configInFlight = false;
                    Future<?> inventory = driverInventory;
                    if (inventory != null) inventory.cancel(true);
                }, button("Cancelar", null, false));
        dialog.panel().setId("adapter-driver-loading");
        Runnable dismiss = dialog.dismiss();
        driverInventory = orchestrator.run("adapter driver capture", () -> {
            AdapterDriver.Snapshot captured = AdapterDriver.capture(target);
            AdapterDriver.Snapshot snapshot = captured.name().isBlank()
                    ? new AdapterDriver.Snapshot(captured.target(), captured.deviceId(), nic.friendly(), captured.capturedAt(),
                    captured.settings(), captured.values(), captured.notes()) : captured;
            Platform.runLater(() -> {
                if (closed || generation != driverGeneration) return;
                dismiss.run();
                if (orchestrator.exclusive(Exclusive.TOOL)) return;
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
        Runnable progress = message(root, I_SETTING, State.NEUTRAL, "Ajustes del adaptador",
                edit.restart() ? "Aplicando ajustes y reiniciando el adaptador. La conexión se interrumpirá temporalmente."
                        : "Guardando ajustes. Los cambios que lo necesiten quedarán pendientes de reiniciar el adaptador.");
        // LA ESPERA DE LA TRANSACCION (HASTA 90 s) ES UN TRABAJO PESADO PUNTUAL; LA SESION ELEVADA TIENE SU PROPIO HILO
        orchestrator.run("adapter settings", () -> {
            AdapterDriver.Result finished = applyAdapterSettings(edit);
            Platform.runLater(() -> {
                configInFlight = false;
                if (closed) return;
                progress.run();
                message(root, I_SETTING, finished.applied() ? State.GOOD : finished.reverted() ? State.AMBER : State.BAD,
                        "Ajustes del adaptador", finished.reason());
                monitoring.adapterChanged();
            });
        });
    }

    /**
     * Aplica el lote en el helper elevado, donde la transacción y su reversión terminan aunque la GUI se cierre. Solo
     * corre una aplicación a la vez (GUI y MCP); sin confirmación en 90 s el estado se informa como no confirmado.
     */
    public static AdapterDriver.Result applyAdapterSettings(AdapterDriver.Edit edit) {
        byte[] request;
        try {
            request = AdapterDriver.encode(edit);
        } catch (IllegalArgumentException e) {
            return new AdapterDriver.Result(false, false, false, "El lote de ajustes no es válido: " + e.getMessage());
        }
        if (!ADAPTER_APPLY.tryAcquire())
            return new AdapterDriver.Result(false, false, false, "Ya se están aplicando ajustes del adaptador; espera a que terminen.");
        // EL PERMISO SE LIBERA CUANDO EL HELPER RESPONDE, AUNQUE ESTE LLAMADOR HAYA DEJADO DE ESPERAR
        FutureTask<AdapterDriver.Result> session = new FutureTask<>(() -> {
            try {
                Elevated.Session<AdapterDriver.Result> s = Elevated.run(true, peer -> exchangeAdapterSettings(peer, request));
                return switch (s.outcome()) {
                    case OK -> s.value();
                    case DECLINED -> new AdapterDriver.Result(false, false, false, "Se canceló la solicitud de permisos; no se aplicaron cambios.");
                    case UNAVAILABLE_IN_DEV -> new AdapterDriver.Result(false, false, false, "La elevación no está disponible.");
                    case FAILED -> new AdapterDriver.Result(false, false, false, "No se pudo iniciar el proceso con permisos de administrador (" + s.code() + ").");
                };
            } finally {
                ADAPTER_APPLY.release();
            }
        });
        // HILO DEDICADO: LA TRANSACCION DEL HELPER DEBE TERMINAR Y LIBERAR EL PERMISO AUNQUE EL LLAMADOR DEJE DE ESPERAR
        Threads.start("nexus-adapter-apply", session);
        try {
            return session.get(ADAPTER_APPLY_MS, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            return new AdapterDriver.Result(false, false, true, "El controlador no confirmó el resultado a tiempo; actualiza el informe.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new AdapterDriver.Result(false, false, true, "Se dejó de esperar la confirmación del controlador; actualiza el informe.");
        } catch (ExecutionException e) {
            LOGGER.error(IT, "adapter settings failed", e.getCause());
            return new AdapterDriver.Result(false, false, true,
                    "No se pudo confirmar el resultado. Consulta el informe del adaptador. " + Text.dash(e.getCause().getMessage()));
        }
    }

    public static AdapterDriver.Result exchangeAdapterSettings(HelperProtocol.Channel peer, byte[] request) {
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

    private void openIpEditor(Adapter requested) {
        boolean bandwidth = orchestrator.exclusive(Exclusive.BANDWIDTH);
        if (bandwidth || configInFlight) {
            message(root, I_EDIT, State.AMBER, "Configuración de red",
                    bandwidth ? "Espera a que termine la medición de ancho de banda."
                            : "Ya existe una edición o transacción de red en curso.");
            return;
        }
        configInFlight = true;
        Runnable configOwner = configClose;
        orchestrator.run("IP editor capture", () -> {
            Adapter.Snapshot snapshot = AdapterFacts.capture();
            Adapter selected = snapshot == null || requested != null ? null : snapshot.primary();
            if (snapshot != null && requested != null) {
                for (Adapter nic: snapshot.nics()) {
                    if (nic.ifIndex() == requested.ifIndex() && nic.guid().equalsIgnoreCase(requested.guid())) {
                        selected = nic;
                        break;
                    }
                }
            }
            Adapter target = selected;
            NetConfig.TemporaryAddressState privacy = NetConfig.temporaryAddressState();
            Platform.runLater(() -> {
                // UNA CAPTURA TARDIA NO REABRE EL EDITOR TRAS CERRAR O SUSTITUIR SU DIALOGO.
                if (closed || configClose != configOwner || orchestrator.exclusive(Exclusive.TOOL)) {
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

    private void applyIpConfiguration(Adapter nic, IpConfigDialog.Request request) {
        Adapter.Target target = new Adapter.Target(nic.ifIndex(), nic.guid());
        List<NetConfig.Apply> plan = request.plan(target);
        if (plan.isEmpty()) {
            configInFlight = false;
            message(root, I_EDIT, State.NEUTRAL, "Configuración de red", "No hay cambios que aplicar.");
            return;
        }
        if (plan.stream().anyMatch(Objects::isNull)) {
            configInFlight = false;
            message(root, I_EDIT, State.BAD, "Configuración de red",
                    "La solicitud no superó la validación local; no se pidió elevación.");
            return;
        }
        Runnable progressDialog = message(root, I_EDIT, State.AMBER, "Configuración de red",
                "Windows solicitará elevación. Nexus revertirá los cambios si la dirección, puerta de enlace o DNS no reaparecen en 20 segundos.");
        // LA TRANSACCION ESPERA A UAC Y A LA REVALIDACION (HASTA ~30 s): TRABAJO PESADO PUNTUAL; EL SONDEO DEL RETORNO
        // DE LA RED CORRE EN EL ABANICO MIENTRAS EL HELPER ESPERA SU CONFIRMACION
        orchestrator.run("IP configuration", () -> {
            try {
                CountDownLatch rehomed = new CountDownLatch(1);
                NetConfig.BatchResult result = NetConfig.applyViaHelper(plan, rehome(target, request, rehomed), rehomed);
                monitoring.networkChanged();
                Platform.runLater(() -> {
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

    /**
     * Acción que el helper ejecuta tras aplicar la configuración: comprueba cada medio segundo, hasta 16 s, que las
     * direcciones, las puertas de enlace (ARP/ND) y el DNS pedidos reaparecen y entonces libera {@code rehomed}; sin
     * esa señal el helper revierte.
     */
    public static Runnable rehome(Adapter.Target target, IpConfigDialog.Request request, CountDownLatch rehomed) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(16);
        Ip stableV6 = request.addStableV6() && request.observedV6() != null
                ? NetConfig.combineIpv6Suffix(request.observedV6(), request.ipv6Suffix()) : null;
        // CADA COMPROBACION ES E/S NATIVA (UN ARP PUEDE TARDAR ~3 s): CORRE EN EL ABANICO Y LA SIGUIENTE LA PROGRAMA EL
        // HILO LIGERO, ASI NINGUN HILO DUERME ESPERANDO A QUE LA RED VUELVA
        Runnable check = new Runnable() {
            @Override
            public void run() {
                if (rehomed(target, request, stableV6)) rehomed.countDown();
                else if (System.nanoTime() < deadline) {
                    try {
                        Threads.light().schedule(() -> Threads.fanout().execute(this), 500, TimeUnit.MILLISECONDS);
                    } catch (RejectedExecutionException closing) {
                        // LA APLICACION SE CIERRA: EL HELPER REVIERTE AL NO RECIBIR LA SEÑAL
                    }
                }
            }
        };
        return () -> Threads.fanout().execute(check);
    }

    private static boolean rehomed(Adapter.Target target, IpConfigDialog.Request request, Ip stableV6) {
        Adapter current = null;
        Adapter.Snapshot snapshot = AdapterFacts.capture();
        if (snapshot != null) for (Adapter nic: snapshot.nics())
            if (target.ifGuid().equalsIgnoreCase(nic.guid())) {
                current = nic;
                break;
            }
        if (current == null || !networkMatches(current, request, stableV6)) return false;
        Ip gatewayIp = !request.ipv4Changed() ? null
                : request.dhcpV4() ? current.gatewayV4() : request.gatewayV4();
        Iphlp.NeighborResolution gateway = gatewayIp == null ? null : Iphlp.resolveNeighbor(current.ifIndex(), gatewayIp);
        Ip gatewayV6Ip = request.gatewayV6Changed() ? request.gatewayV6() : null;
        Iphlp.NeighborResolution gatewayV6 = gatewayV6Ip == null ? null
                : Iphlp.resolveNeighbor(ipv6IfIndex(target.ifGuid(), current.ifIndex()), gatewayV6Ip);
        return (gateway == null || gateway.mac() != null) && (gatewayV6 == null || gatewayV6.mac() != null);
    }

    private static boolean networkMatches(Adapter nic, IpConfigDialog.Request request, Ip stableV6) {
        if (request.ipv4Changed()) {
            if (request.dhcpV4()) {
                // UN LEASE DHCP VALIDO NO ES APIPA (169.254/16): ESA LA ASIGNA WINDOWS CUANDO NINGUN SERVIDOR RESPONDE
                if (!nic.dhcpV4Enabled() || nic.gatewayV4() == null
                        || nic.unicastV4().stream().noneMatch(address -> address.preferred()
                        && address.ip().scope() != Ip.Scope.LINK)) return false;
            } else if (request.ipv4() == null || nic.unicastV4().stream().noneMatch(address -> address.ip().same(request.ipv4().ip())
                    && address.prefixLength() == request.ipv4().prefixLength() && address.preferred())
                    || nic.gatewayV4() == null || !nic.gatewayV4().same(request.gatewayV4())) return false;
        }
        if (request.addStableV6() && nic.unicastV6().stream().noneMatch(address -> address.ip().same(stableV6)
                && address.prefixLength() == request.observedV6().prefixLength() && address.preferred())) return false;
        if (request.gatewayV6Changed() && (nic.gatewayV6() == null || !nic.gatewayV6().same(request.gatewayV6()))) return false;
        if (request.dnsChanged()) {
            List<Ip> active = new ArrayList<>(nic.dnsV4());
            active.addAll(nic.dnsV6());
            if (request.dnsAutomatic()) {
                return !active.isEmpty();
            } else return request.dns().stream().allMatch(server -> active.stream().anyMatch(address -> address.same(server)));
        }
        return true;
    }

    private static int ipv6IfIndex(String guid, int fallback) {
        for (Adapter adapter: Iphlp.adapters())
            if (guid.equalsIgnoreCase(adapter.guid()) && adapter.ipv6IfIndex() > 0) return adapter.ipv6IfIndex();
        return fallback;
    }

    private void pingDevice(String connection, Ip target) {
        if (target == null) return;
        int index = Segment.interfaceIndex(connection);
        if (index <= 0 || monitoring.diagnosis().snapshot().adapters().stream().flatMap(nic -> nic.networks().stream())
                .noneMatch(network -> network.id().equals(connection))) {
            message(root, I_HEART, State.AMBER, "Ping", "La conexión del dispositivo ya no está disponible.");
            return;
        }
        Adapter.Snapshot adapters = AdapterFacts.capture();
        try { Diagnostics.source(adapters, target.inet(), index); }
        catch (IllegalArgumentException unavailable) {
            message(root, I_HEART, State.AMBER, "Ping", unavailable.getMessage());
            return;
        }
        monitoring.pingDevice(target.text(), index,
                adapters.nics().stream().filter(nic -> nic.ifIndex() == index).map(Adapter::guid).findFirst().orElse(""));
        dashboard.showPing();
    }

    private void wakeDevice(String connection, Device device) {
        // SOLO UNA MAC UNICAST IDENTIFICA LA TARJETA A DESPERTAR; SI LA FILA NO LA TIENE SE PIDE AL USUARIO
        Mac mac = device.mac();
        if (mac != null && mac.unicast()) { sendWake(connection, device, mac); return; }
        TextField address = new TextField();
        address.setId("wake-mac");
        address.setPromptText("AA:BB:CC:DD:EE:FF");
        Label hint = styled("MAC no disponible. Introduce la del dispositivo que quieres despertar.", "nx-sub");
        hint.setWrapText(true);
        Button send = button("Enviar WoL", I_POWER, true);
        send.setDisable(true);
        address.textProperty().addListener((observable, old, value) -> {
            Mac typed = Mac.parse(value);
            send.setDisable(typed == null || !typed.unicast());
        });
        var dialog = dialog(root, I_POWER, "Wake-on-LAN · " + device.name(), device.ip().text(),
                new VBox(10, hint, address), 530, 230, () -> {}, button("Cancelar", null, false), send);
        dialog.panel().setId("wake-mac-dialog");
        Runnable dismiss = dialog.dismiss();
        send.setOnAction(event -> {
            Mac entered = Mac.parse(address.getText());
            if (entered == null || !entered.unicast()) return;
            dismiss.run();
            sendWake(connection, device, entered);
        });
        address.requestFocus();
    }

    public Computer computerSnapshot() { return monitoring.diagnosis().snapshot(); }

    public NetworkDiagnosis diagnosis() { return monitoring.diagnosis(); }
    public boolean busy() { return configInFlight || orchestrator.exclusive(Exclusive.BANDWIDTH); }
    public void configurationBusy(boolean value) { configInFlight = value; }

    /** Pide al usuario autorizar a un agente de IA en el MCP; la decisión se entrega una sola vez, desde el hilo FX. */
    public void authorizeAgent(String harness, String model, String workspace, String client, Consumer<Boolean> decision) {
        Platform.runLater(() -> {
            if (closed) { decision.accept(false); return; }
            Label request = styled("El agente \"" + model + "\" de \"" + harness + "\" quiere acceder al MCP de Nexus en el workspace \"" + workspace + "\"", "nx-body");
            request.setWrapText(true);
            request.setMaxWidth(Double.MAX_VALUE);
            Label scope = styled("El acceso dura hasta cerrar Nexus: permite leer el diagnóstico, lanzar pruebas y cambiar la configuración de red.", "nx-sub");
            scope.setWrapText(true);
            scope.setMaxWidth(Double.MAX_VALUE);
            Button reject = button("Rechazar", null, false), accept = button("Aceptar", null, true);
            // CERRAR EL DIALOGO SIN PULSAR NADA (ESC O CLIC FUERA) TAMBIEN RECHAZA; LA DECISION SE ENTREGA UNA SOLA VEZ
            boolean[] answered = {false};
            var dialog = dialog(root, I_SHIELD, "Solicitud de acceso al MCP", client.isBlank() ? "Cliente MCP sin identificar" : "Cliente MCP: " + client,
                    new VBox(10, request, scope), 580, 260, () -> { if (!answered[0]) { answered[0] = true; decision.accept(false); } }, reject, accept);
            dialog.panel().setId("mcp-consent-dialog");
            Runnable dismiss = dialog.dismiss();
            accept.setOnAction(event -> { answered[0] = true; decision.accept(true); dismiss.run(); });
            reject.setOnAction(event -> { answered[0] = true; decision.accept(false); dismiss.run(); });
            // EL AGENTE ESPERA LA RESPUESTA: LA VENTANA SE RESTAURA Y PASA AL FRENTE
            if (root.getScene() != null && root.getScene().getWindow() instanceof Stage stage) { stage.setIconified(false); stage.toFront(); }
        });
    }

    public String mode() {
        return activeMode;
    }

    public Object modeController() { return modeController; }

    public void mode(String mode) {
        if (closed || configInFlight) throw new IllegalStateException("Nexus is closed or changing adapter configuration");
        if (mode.equals(mode())) return;
        if (!Set.of("diagnosis", "load").contains(mode))
            throw new IllegalArgumentException("Unknown tool mode: " + mode);
        closeTool();
        switch (mode) {
            case "load" -> openLoadTest();
            default -> {}
        }
        if (!mode.equals("diagnosis") && toolNode == null) throw new IllegalStateException("Tool mode could not start");
    }

    private void sendWake(String connection, Device device, Mac mac) {
        orchestrator.run("Wake-on-LAN", () -> {
            LanActions.WakeResult result;
            try {
                LanActions.WakeRoute route = LanActions.wakeRoute(AdapterFacts.capture(), Segment.interfaceIndex(connection),
                        device.ip(), VPN.cidrs());
                result = LanActions.wakeOnLan(mac, route);
            } catch (IllegalArgumentException failure) { result = new LanActions.WakeResult(false, failure.getMessage()); }
            LanActions.WakeResult sent = result;
            Platform.runLater(() -> {
                if (!closed) message(root, I_POWER, sent.sent() ? State.NEUTRAL : State.BAD,
                        "Wake-on-LAN · " + device.name(), sent.reason());
            });
        });
    }

    private void scanDevice(String connection, Device device) {
        if (activePortScan != null && !activePortScan.completion().isDone()) {
            message(root, I_PORTS, State.AMBER, "Escaneo de puertos", "Ya existe un escaneo activo.");
            return;
        }
        PortScanner.Scope scope = deviceScope(connection, device);
        String invalid = PortScanner.validate(device.ip(), scope, PortScanner.MIN_PORT, PortScanner.MAX_PORT);
        if (invalid != null) {
            message(root, I_PORTS, State.AMBER, "Escaneo de puertos", invalid);
            return;
        }
        Label detail = styled("El escaneo puede tardar varios minutos. Se probará este dispositivo por su conexión y podrás cancelarlo.", "nx-sub");
        detail.setWrapText(true);
        Button scan = button("Escanear", I_PORTS, true);
        Button cancel = button("Cancelar", null, false);
        var dialog = dialog(root, I_PORTS, "Escanear 65,535 puertos", device.name() + " · " + device.ip(),
                new VBox(detail), 600, 250, () -> {}, cancel, scan);
        dialog.panel().setId("port-scan-confirmation");
        Runnable dismiss = dialog.dismiss();
        scan.setOnAction(event -> {
            dismiss.run();
            showPortScan(device, deviceScope(connection, device));
        });
        cancel.requestFocus();
    }

    private PortScanner.Scope deviceScope(String connection, Device device) {
        Ip address = device.ip();
        boolean observed = monitoring.diagnosis().snapshot().adapters().stream().flatMap(adapter -> adapter.networks().stream())
                .filter(network -> network.id().equals(connection)).flatMap(network -> network.devices().stream())
                .anyMatch(host -> host.addresses().stream().anyMatch(address::same));
        int index = Segment.interfaceIndex(connection);
        return new PortScanner.Scope(observed ? List.of(address) : List.of(), List.of(), index);
    }

    private void showPortScan(Device device, PortScanner.Scope scope) {
        String invalid = PortScanner.validate(device.ip(), scope, PortScanner.MIN_PORT, PortScanner.MAX_PORT);
        if (invalid != null) {
            message(root, I_PORTS, State.AMBER, "Escaneo de puertos", invalid);
            return;
        }
        FxmlView scanView = new FxmlView("/ui/dialogs/port-scan.fxml");
        Label progressText = scanView.node("progressText");
        ProgressBar progress = scanView.node("progress");
        TextArea openPorts = scanView.node("openPorts");

        synchronized (portScanner) {
            lastPortScan = null;
            lastOpenPorts = List.of();
            lastPortScanAt = 0;
        }
        AtomicInteger finished = new AtomicInteger();
        List<Integer> found = Collections.synchronizedList(new ArrayList<>());
        PortScanner.Handle handle;
        try {
            handle = portScanner.scan(device.ip(), scope, PortScanner.MIN_PORT,
                    PortScanner.MAX_PORT, LAN.portMs, result -> {
                        int done = finished.incrementAndGet();
                        if (result.status() == PortScanner.Status.OPEN) found.add(result.port());
                        if (done % 256 == 0) Platform.runLater(() -> {
                            if (progress.getScene() == null || progress.getProgress() >= 1) return;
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
        } catch (IllegalArgumentException | IllegalStateException unavailable) {
            message(root, I_PORTS, State.AMBER, "Escaneo de puertos", unavailable.getMessage());
            return;
        }
        activePortScan = handle;
        Button cancel = button("Cancelar", null, false);
        var dialog = dialog(root, I_PORTS, "Puertos · " + device.name(), device.ip() + " · TCP 1–65535", scanView.root(),
                640, 500, () -> {
                    if (!handle.completion().isDone()) handle.cancel();
                }, cancel);
        dialog.panel().setId("port-scan-popup");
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
                if (dialog.panel().getScene() == null) return;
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

    // ===================== INTERFAZ DE PRUEBAS Y ANCHO DE BANDA =====================

    private void selectTestAdapter(Adapter nic) {
        if (configInFlight) {
            dashboard.updateTestAdapter(Diagnostics.selectedGuid());
            message(root, I_SETTING, State.AMBER, "Interfaz de pruebas", "Espera a que termine la configuración del adaptador.");
            return;
        }
        if (orchestrator.exclusive(Exclusive.BANDWIDTH)) {
            // EL CAMBIO ESPERA AL CIERRE DE LOS SOCKETS Y DEL MUESTREO DE BUFFERBLOAT.
            pendingTestAdapter = nic;
            testAdapterPending = true;
            dashboard.updateTestAdapter(Diagnostics.selectedGuid());
            cancelBandwidth();
            return;
        }
        if (activePortScan != null) activePortScan.cancel();
        lastBandwidthAt = lastBloatAt = 0;
        lastBandwidth = null;
        lastBloat = null;
        monitoring.select(nic);
        dashboard.updateTestAdapter(Diagnostics.selectedGuid());
    }

    public void runBandwidth() {
        if (closed || orchestrator.exclusive() || configInFlight) return;
        NexusConfig.Bandwidth config = BANDWIDTH.copy();
        monitoring.exclusive(Exclusive.BANDWIDTH, true);
        // EL FOCO SALE DEL BOTON ANTES DE DESHABILITARLO: SI NO, JAVAFX LO TRAVERSA AL SIGUIENTE CAMPO ENFOCABLE
        // (BAJO EL PLIEGUE) Y EL SCROLLPANE LO REVELA, SALTANDO LA PAGINA
        root.requestFocus();
        dashboard.bandwidthRunning(true);
        dashboard.bandwidthResults("—", "—", "—");
        dashboard.updateBandwidth(0, false, "DESCARGA", "", "Preparando…");

        // VIRTUAL A PROPOSITO: INTERRUMPIRLO CIERRA LOS SOCKETS iperf3/HTTP EN LOS QUE ESPERA (CANCELAR AL INSTANTE). SUS ECOS
        // ICMP Y SU DNS CORREN EN EL ABANICO; AQUI SOLO QUEDAN LECTURAS NATIVAS CORTAS (ADAPTADORES, < 40 ms)
        bandwidthWorker = Threads.virtual("nexus-bandwidth", () -> {
            try {
                runBandwidth(config);
            } catch (Throwable t) {
                // SIN ESTA GUARDA UN THROWABLE DEJARIA LA EXCLUSIVIDAD ACTIVA PARA SIEMPRE (TODAS LAS SONDAS APAGADAS)
                LOGGER.error(IT, "bandwidth run failed unexpectedly", t);
                Platform.runLater(() -> {
                    if (closed) return;
                    dashboard.updateBandwidth(0, false, "ERROR", "", "Error");
                    dashboard.bwRefresh.setDisable(false);
                    onBandwidthDone();
                });
            }
        });
        bandwidthWorker.start();
    }

    public boolean bandwidthRunning() { return orchestrator.exclusive(Exclusive.BANDWIDTH); }

    public void cancelBandwidth() {
        if (!orchestrator.exclusive(Exclusive.BANDWIDTH) || bandwidthWorker == null) return;
        dashboard.bwCancel.setDisable(true);
        dashboard.updateBandwidth(0, false, "DETENIENDO", "", "Cerrando la prueba…");
        bandwidthWorker.interrupt();
    }

    // CUERPO DE LA MEDICION (FUERA DEL HILO FX): BUFFERBLOAT + CARGA; LOS CALLBACKS LIBERAN EL GATE VIA onBandwidthDone
    private void runBandwidth(NexusConfig.Bandwidth config) {
        var listener = new Bandwidth.Listener() {
            private Bufferbloat bloat;
            private double download = Double.NaN, uploadRate = Double.NaN;

            @Override
            public void starting(boolean upload, int attempt, int attempts) throws InterruptedException {
                if (closed) throw new InterruptedException();
                boolean baseline = bloat == null;
                if (baseline) {
                    bloat = Bufferbloat.forAnchor(monitoring.gatewayV4());
                    bloat.start();
                }
                Platform.runLater(() -> {
                    if (closed) return;
                    dashboard.updateBandwidth(0, upload, "PREPARANDO", "",
                            (upload ? "Subida" : "Descarga") + " · intento " + attempt + "/" + attempts
                                    + (baseline ? " · midiendo latencia en reposo…" : " · conectando…"));
                });
                if (baseline) Thread.sleep(BANDWIDTH_TIMING.bloatBaselineMs);
            }

            @Override
            public void retrying(boolean upload, int retry, int retries, String reason) {
                bloat.retry(upload);
                Platform.runLater(() -> {
                    if (!closed) dashboard.updateBandwidth(0, upload, "REINTENTO", "",
                            (upload ? "Subida" : "Descarga") + " · reintento " + retry + "/" + retries + " · " + Text.dash(reason));
                });
            }

            @Override
            public void completed(boolean upload, double mbps) {
                if (upload) uploadRate = mbps;
                else download = mbps;
                String dl = Double.isFinite(download) ? Text.rateLine(download) : "—";
                String ul = Double.isFinite(uploadRate) ? Text.rateLine(uploadRate) : "—";
                Platform.runLater(() -> {
                    if (!closed) dashboard.bandwidthResults(dl, ul, "—");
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
                // RETIENE EL RESULTADO DE ANCHO DE BANDA PARA EL INFORME, NO SOLO PARA LA VISTA
                lastBandwidth = new BandwidthResult(dl, ul, jitter, true, "");
                lastBandwidthAt = System.currentTimeMillis();
                LOGGER.info(IT, "Bufferbloat {} baseline={}ms downBloat={}ms upBloat={}ms p95Down={}ms p95Up={}ms upload={}",
                        r.grade(), r.baselineMs(), r.downBloatMs(), r.upBloatMs(), r.p95Down(), r.p95Up(), r.upPresent());
                Platform.runLater(() -> {
                    if (closed) return;
                    // LA AGUJA YA VUELVE A CERO AL CERRAR LA FASE; LOS PROMEDIOS PERMANECEN EN LA FILA DE RESULTADOS
                    boolean showUpload = ul > 0;
                    dashboard.updateBandwidth(0, showUpload, "COMPLETADO", "", "Completado");
                    dashboard.bandwidthResults(Text.rateLine(dl), Text.rateLine(ul), Math.round(jitter) + " ms");
                    // BUFFERBLOAT: REPOSO, p95 Y VEREDICTO VIVEN EN LA FILA DE STATS DEL ANCHO DE BANDA
                    dashboard.updateBufferbloat(r);
                    dashboard.bwRefresh.setDisable(false);
                    onBandwidthDone();
                });
            }

            @Override
            public void failed(String reason) {
                boolean cancelled = Thread.currentThread().isInterrupted();
                if (bloat != null && !Double.isFinite(uploadRate)) bloat.retry(Double.isFinite(download));
                BufferbloatResult r = bloat != null ? bloat.finish()
                        : new BufferbloatResult(-1, -1, -1, "N/A", -1, -1, false);
                bloat = null;
                lastBloat = r;
                lastBloatAt = System.currentTimeMillis();
                // RETIENE FASES COMPLETADAS; SOLO LAS PENDIENTES QUEDAN SIN VALOR EN EL REPORTE.
                lastBandwidth = new BandwidthResult(download, uploadRate, Double.NaN, false, cancelled ? "Cancelado" : reason);
                lastBandwidthAt = System.currentTimeMillis();
                Platform.runLater(() -> {
                    if (closed) return;
                    dashboard.updateBandwidth(0, false, cancelled ? "CANCELADO" : "ERROR", "",
                            cancelled ? "Prueba detenida" : Text.dash(reason));
                    dashboard.updateBufferbloat(r);
                    dashboard.bwRefresh.setDisable(false);
                    onBandwidthDone();
                });
            }
        };
        try {
            Bandwidth.run(listener, config);
        } finally {
            if (listener.bloat != null) listener.bloat.finish();
        }
    }

    // FIN DEL ANCHO DE BANDA: LIBERA LA EXCLUSIVIDAD; LA TRAZA PENDIENTE Y LAS RONDAS PERDIDAS SE RETOMAN SOLAS
    private void onBandwidthDone() {
        if (closed) return;
        // LA TRANSICION TAMBIEN MODIFICA CONTROLES; TODA ELLA PERTENECE AL HILO FX.
        if (!Platform.isFxApplicationThread()) {
            Platform.runLater(this::onBandwidthDone);
            return;
        }
        bandwidthWorker = null;
        dashboard.bandwidthRunning(false);
        monitoring.exclusive(Exclusive.BANDWIDTH, false);
        if (testAdapterPending) {
            testAdapterPending = false;
            Adapter selected = pendingTestAdapter;
            pendingTestAdapter = null;
            selectTestAdapter(selected);
        }
    }

    // ===================== MAPEOS A FILAS DE LA UI =====================

    static List<TraceRow> displayLegs(List<Traceroute.Leg> legs, boolean v4Mapped) {
        List<TraceRow> rows = new ArrayList<>();
        for (Traceroute.Leg leg: legs) {
            if (legs.size() > 1) rows.add(new TraceRow("", Tone.ACCENT, leg.label(),
                    leg.source() == null ? leg.detail() : leg.source().text() + " → " + leg.target().text(), ""));
            rows.addAll(displayHops(leg.hops(), v4Mapped && !leg.kind().equals("carrier")));
        }
        return rows;
    }

    // AGRUPA SOLO LA PRESENTACIÓN; LA TRAZA CRUDA CONSERVA CADA TTL PARA TOPOLOGÍA, EVENTOS Y REPORTE.
    static List<TraceRow> displayHops(List<Hop> source, boolean v4Mapped) {
        List<TraceRow> rows = new ArrayList<>();
        for (int index = 0; index < source.size(); index++) {
            Hop h = source.get(index);
            if (!h.ok()) {
                int end = index;
                while (end + 1 < source.size() && !source.get(end + 1).ok()) end++;
                int count = end - index + 1;
                String number = count == 1 ? Integer.toString(h.n())
                        : h.n() + "–" + source.get(end).n();
                rows.add(new TraceRow(number, Tone.SUBTLE, "· · ·",
                        count == 1 ? "sin respuesta" : "sin respuesta x" + count, ""));
                index = end;
                continue;
            }
            // EN MODO v4-EN-v6, LOS SALTOS v4 SE MUESTRAN COMO ::ffff:a.b.c.d PARA REFLEJAR EL MODO
            Ip ip = v4Mapped ? h.ip().mapped() : h.ip();
            rows.add(new TraceRow(Integer.toString(h.n()), Tone.GOOD, ip.text(), h.host(), h.ms()));
        }
        return rows;
    }

    // EL DIAGNOSTICO CONTINUO ENTREGA AQUI CADA RESULTADO VIGENTE, YA EN EL HILO FX
    private final class MonitorView implements Monitoring.View {
        @Override public void post(Runnable action) { Platform.runLater(action); }
        @Override public boolean onViewThread() { return Platform.isFxApplicationThread(); }
        @Override public void network(Computer snapshot) { dashboard.applyNetwork(snapshot); }
        @Override public void ping(PingStats stats) {
            dashboard.updatePing(stats.last(), stats.min(), stats.avg(), stats.max(), stats.jitter(), stats.loss(), stats.series());
        }
        @Override public void pingTarget(String text) { dashboard.pingTarget(text); }
        @Override public void pingPaused(boolean paused) { dashboard.pingPaused(paused); }
        @Override public void dualStack(DualStack.Assessment assessment, Eyeballs.Report eyeballs, long at) {
            dashboard.path().updateDualStack(assessment, eyeballs, at);
        }
        @Override public void lan(LanAnomalies lan) { dashboard.path().updateLan(lan); }
        @Override public void pathMtu(Iphlp.PathSnapshot paths, Pmtu.PathMtu measured, int mtuV4, int mtuV6, String guid, long at) {
            dashboard.path().updatePathMtus(paths);
            dashboard.path().updatePmtu(measured, mtuV4, mtuV6, guid, at);
        }
        @Override public void wifi(WifiState wifi, long at) { dashboard.path().updateWifi(wifi, at); }
        @Override public void routes(Adapter.Snapshot adapters, List<Iphlp.IfStats> stats, long at) {
            dashboard.path().updateRoutes(adapters, stats, at);
        }
        @Override public void identity(PublicIdentity identity, String guid, String guidV6) { dashboard.updateIdentity(identity, guid, guidV6); }
        @Override public void providers(Map<Ip, Asn> providers) { dashboard.path().updatePublicProviders(providers); }
        @Override public void nic(SystemInfo.NicHealth primary, List<NicHardware.NicDevice> devices, int year, long at) {
            dashboard.path().updateNic(primary, devices, year, at);
        }
        @Override public void interference(Interference result, boolean wifi) { dashboard.security().updateInterference(result, wifi); }
        // LAS PILDORAS YA CUENTAN EL RESULTADO; LA ETIQUETA DE PROGRESO SOLO VIVE DURANTE LA CORRIDA
        @Override public void deep(DeepDiagnosis.DeepResult result) {
            deepResult.setText("");
            dashboard.security().updateDeepDiagnosis(result);
        }
        @Override public void deepProgress(String text) { deepResult.setText(text); }
        @Override public void cgnat(TopologyUpstream.CgnatCriterion criterion) { dashboard.cgnat(criterion); }
        @Override public void egressAsn(String label) { dashboard.updateEgressAsn(label); }
        @Override public void resolver(Ip ip, DnsAggregate measured) {
            if (measured == null) {
                dashboard.updateResolver(ip, "—", "—", DashboardScreen.DnsStatus.DISABLED);
                return;
            }
            DashboardScreen.DnsStatus status = measured.ok() == 0 ? DashboardScreen.DnsStatus.ERROR
                    : measured.ok() < measured.total() ? DashboardScreen.DnsStatus.DEGRADED : DashboardScreen.DnsStatus.OK;
            dashboard.updateResolver(ip, Text.msOrDash(measured.ok() > 0 ? Math.round(measured.sumMs() / measured.ok()) : -1),
                    Text.msOrDash(Math.round(measured.dnssecMs())), status);
        }
        @Override public void dnsHealth(List<DnsHealth> health) { dashboard.updateDnsHealth(health); }
        @Override public void hotVisor(List<HotVisor.Row> rows) { dashboard.updateHotVisor(rows); }
        @Override public void hotVisorPaused(boolean bandwidth) {
            dashboard.hotVisorHint(bandwidth ? "En pausa: medición de ancho de banda en curso." : DashboardScreen.HOT_WAITING);
        }
        @Override public void trace(List<Traceroute.Leg> legs, boolean v4Mapped, String status) {
            dashboard.updateTrace(displayLegs(legs, v4Mapped), status);
        }
        // EL FOCO SALE DEL BOTON ANTES DE DESHABILITARLO PARA QUE EL SCROLL NO SALTE AL SIGUIENTE CAMPO
        @Override public void traceBusy(boolean busy) {
            if (busy) root.requestFocus();
            dashboard.traceRefresh.setDisable(busy);
        }
    }
}
