package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.Asn;
import com.nexus.diagnosis.net.Bandwidth;
import com.nexus.diagnosis.net.Bufferbloat;
import com.nexus.diagnosis.net.DeepDiagnosis;
import com.nexus.diagnosis.net.DeviceKind;
import com.nexus.diagnosis.net.DnsCheck;
import com.nexus.diagnosis.net.DnsGuard;
import com.nexus.diagnosis.net.DualStack;
import com.nexus.diagnosis.net.Eyeballs;
import com.nexus.diagnosis.net.Etw;
import com.nexus.diagnosis.net.Family;
import com.nexus.diagnosis.net.IdentityProbe;
import com.nexus.diagnosis.net.Interference;
import com.nexus.diagnosis.net.Iphlp;
import com.nexus.diagnosis.net.IpTool;
import com.nexus.diagnosis.net.NetServices;
import com.nexus.diagnosis.net.NetTool;
import com.nexus.diagnosis.net.NicHardware;
import com.nexus.diagnosis.net.Oui;
import com.nexus.diagnosis.net.Ping;
import com.nexus.diagnosis.net.Pmtu;
import com.nexus.diagnosis.net.ProxyConfig;
import com.nexus.diagnosis.net.RootStore;
import com.nexus.diagnosis.net.SystemInfo;
import com.nexus.diagnosis.net.ThreadTool;
import com.nexus.diagnosis.net.TlsInspect;
import com.nexus.diagnosis.net.Topology;
import com.nexus.diagnosis.net.Traceroute;
import com.nexus.diagnosis.net.Wifi;
import com.nexus.diagnosis.report.BandwidthResult;
import com.nexus.diagnosis.report.DiagnosisReport;
import com.nexus.diagnosis.report.LiveTopology;
import com.nexus.diagnosis.report.LiveTopology.TopoSeed;
import com.nexus.diagnosis.report.PdfReportRenderer;
import com.nexus.diagnosis.report.PingStats;
import com.nexus.diagnosis.report.ReportCollector;
import com.nexus.diagnosis.report.ReportInput;
import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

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
import static com.nexus.diagnosis.ui.Fluent.I_STREAM;
import static com.nexus.diagnosis.ui.Fluent.N300;
import static com.nexus.diagnosis.ui.Fluent.N600;
import static com.nexus.diagnosis.ui.Fluent.TEXT;
import static com.nexus.diagnosis.ui.Fluent.hgrow;
import static com.nexus.diagnosis.ui.Fluent.icon;
import static com.nexus.diagnosis.ui.Fluent.iconChip;
import static com.nexus.diagnosis.ui.Fluent.styled;

/**
 * Controlador raiz: arma el marco de ventana, alterna dashboard/configuracion y orquesta las sondas
 * de red en hilos de fondo segun los ajustes editables, volcando cada resultado al hilo de JavaFX.
 */
public final class MainController {
    private static final Marker IT = MarkerManager.getMarker(MainController.class.getSimpleName());
    // PLAZO DEL LOTE DE ENRIQUECIMIENTO: LO QUE NO RESOLVIO A TIEMPO ENTRA EN EL SIGUIENTE BARRIDO, NO CUELGA EL LOTE
    private static final long ENRICH_BATCH_TIMEOUT_MS = 45_000;

    private final StackPane root = new StackPane();

    private final Settings settings = Settings.get();
    private final StackPane views = new StackPane();
    private DashboardView dashboard;
    private Node dashNode;
    private Node configNode;
    // CONTROL DEL DIAGNOSTICO PROFUNDO (§13): BOTON CON ESCUDO UAC Y LINEA DE RESULTADO HONESTA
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
    private volatile boolean tracing;
    private volatile boolean measuring;
    // GATE DE EXCLUSIVIDAD: MIENTRAS MIDE EL ANCHO DE BANDA, LAS DEMAS SONDAS SE SALTAN
    private volatile boolean bandwidthRunning;
    private volatile boolean started;
    private volatile boolean pingInFlight;
    private volatile boolean discovering;
    private volatile boolean discoveryScheduled;
    // HECHOS PARA EL RESCAN Y LA DETECCION CGNAT (c): IP LOCAL, GATEWAY, ASN DE LA IP PUBLICA Y DEL PRIMER PUBLICO
    private volatile String factsLocalV4, factsGatewayV4;
    private volatile Asn publicAsn, egressAsn;
    // IDENTIDAD PUBLICA COMPLETA: LA IP PUBLICA Y EL ISP DE RDAP SON LO QUE PIDE UNA MESA DE SOPORTE
    private volatile IdentityProbe.Identity lastIdentity;
    private volatile int privateLevels;
    // ULTIMOS RESULTADOS DE LA ETAPA X3 (§7 EXT. / §8) PARA QUE X+1 LOS CONSUMA
    private volatile Bufferbloat.Result lastBloat;
    private volatile Eyeballs.Report lastEyeballs;
    private volatile DualStack.Assessment lastDualStack;
    // ULTIMA FOTO DE HARDWARE X5 (§9 NIC / §12 WIFI); wifiTask REFRESCA EL ESCANEO SOLO SI EL NIC ACTIVO ES INALAMBRICO
    private volatile SystemInfo.Hardware lastHardware;
    private volatile ScheduledFuture<?> wifiTask;
    private volatile boolean hardwareInFlight;
    // PATH MTU (§X1) Y FOTO DE ADAPTADORES/RUTAS: HANDOFFS QUE X+1b PINTA; ANTES EL PMTU SOLO LLEGABA AL LOG
    private volatile Pmtu.PathMtu lastPmtu;
    private volatile AdapterFacts.Snapshot lastAdapters;
    // SELLOS DE MEDICION (epoch-ms) DE LOS HANDOFFS DE UN SOLO DISPARO: LAS TARJETAS MUESTRAN "medido a las hh:mm"
    private volatile long lastBloatAt, lastEyeAt, lastPmtuAt, lastHardwareAt, lastAdaptersAt;
    // ULTIMA FOTO DE INTERFERENCIA X6 (§5 TLS/PROXY / §10 SERVICIOS / §11 ETW) PARA QUE X+1 LA LEA DE UNA VEZ
    private volatile Interference lastInterference;
    // SELLO DE MEDICION DE LA INTERFERENCIA (epoch-ms): LA TARJETA MUESTRA "medido a las hh:mm"
    private volatile long lastInterferenceAt;
    // ULTIMO DIAGNOSTICO PROFUNDO X7 (§13): DATOS DEL LIMITE ELEVADO O UN ESTADO HONESTO, PARA QUE X+1 LO PINTE
    private volatile DeepDiagnosis.DeepResult lastDeepDiagnosis;
    // ULTIMA SALUD DNS (§4/§4.4) POR IP DE RESOLVER, PARA QUE X+1 ALIMENTE LAS PILDORAS; CONTADOR DE CICLO DEL GUARDIA
    private final Map<String, DnsGuard.Health> health = new ConcurrentHashMap<>();
    private volatile int dnsCycle;
    // HANDOFFS DEL REPORTE (X+2a): LAS SERIES VIVAS SE PUBLICAN COMO RECORDS INMUTABLES Y LA TOPOLOGIA SE RETIENE
    // EN EL MODELO; EL REPORTE LOS LEE SIN RASPAR LA UI NI TOCAR pingWindow/traceHops DESDE OTRO HILO
    private volatile PingStats lastPing;
    private volatile List<Traceroute.Hop> lastTrace;
    private volatile BandwidthResult lastBandwidth;
    private volatile long lastPingAt, lastTraceAt, lastBandwidthAt, lastIdentityAt, lastDeepDiagnosisAt;
    private final LiveTopology topology = new LiveTopology();
    private volatile String factsHost;

    MainController() {
        root.getStyleClass().add("nx-app-bg");
        dashboard = new DashboardView();
        dashNode = dashboard.node();
        views.getChildren().add(dashNode);

        // LA UI LLENA LA VENTANA DE BORDE A BORDE (SIN ISLA NI MARGEN)
        VBox frame = new VBox(titleBar(), views);
        frame.getStyleClass().add("nx-window-frame");
        VBox.setVgrow(views, Priority.ALWAYS);
        root.getChildren().add(frame);

        // DIAGNOSTICO PROFUNDO: BOTON Y RESULTADO VIVEN EN LA SECCION "INTERFERENCIA" (X+1c)
        dashboard.setDeepControls(deepBtn, deepResult);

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
            dashboard.setBandwidthNote(Settings.BW_ATTRIBUTION);
            onBandwidthDone();
        }

        // ATAJO DE VERIFICACION / SOPORTE
        if ("config".equalsIgnoreCase(System.getenv("NEXUS_VIEW"))) openConfig();

        LOGGER.info(IT, "Dashboard UI built");
    }

    StackPane node() { return root; }

    // COSTURA DEL REPORTE (X+2a): REUNE LOS HANDOFFS Y DELEGA EN EL COLECTOR; NO SONDEA NI TOCA NODOS FX.
    // X+2b LA CONECTA A UN BOTON DE EXPORTACION; DEBE INVOCARSE FUERA DEL HILO FX
    DiagnosisReport buildReport() {
        ReportInput in = new ReportInput(System.currentTimeMillis(), factsHost, lastIdentity, publicAsn, egressAsn,
                privateLevels, factsLocalV4, factsGatewayV4, lastIdentityAt, lastAdapters, lastAdaptersAt,
                lastPmtu, lastPmtuAt, lastBloat, lastBloatAt, lastEyeballs, lastDualStack, lastEyeAt, lastPing,
                lastPingAt, lastTrace, lastTraceAt, lastBandwidth, lastBandwidthAt, lastHardware, lastHardwareAt,
                List.copyOf(health.values()), lastInterference, lastInterferenceAt, lastDeepDiagnosis,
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
        btn.setDisable(true);
        pool.submit(() -> {
            try {
                var r = new PdfReportRenderer().render(buildReport());
                Files.write(target.toPath(), r.bytes());
                LOGGER.info(IT, "PDF report written to {} ({} bytes)", target, r.bytes().length);
            } catch (Throwable e) {
                // Throwable Y NO SOLO EXCEPTION: submit(Runnable) TRAGA LO QUE ESCAPE Y EL FALLO SERIA INVISIBLE
                LOGGER.warn(IT, "PDF report export failed", e);
            } finally {
                Platform.runLater(() -> btn.setDisable(false));
            }
        });
    }

    private HBox titleBar() {
        VBox brand = new VBox(styled("Nexus Diagnosis", "nx-card-title"),
                styled("Diagnóstico de internet y red local", "nx-sub"));

        // DIAGNOSTICO PROFUNDO (§13): REUBICADO A LA SECCION "INTERFERENCIA" (X+1c); SOLO QUEDA EL BOTON CONFIG
        deepResult = styled("", "nx-sub");
        deepBtn = new Button("Diagnóstico profundo");
        deepBtn.setGraphic(icon(I_SHIELD, 14, AMBER));
        deepBtn.getStyleClass().add("nx-btn");
        deepBtn.setOnAction(e -> runDeepDiagnosis());

        Button reportBtn = new Button("Reporte en PDF");
        reportBtn.setGraphic(icon(I_SAVE, 14, TEXT));
        reportBtn.getStyleClass().add("nx-btn");
        reportBtn.setOnAction(e -> exportReport(reportBtn));

        Button configBtn = new Button("Configuración");
        configBtn.setGraphic(icon(I_SETTING, 14, TEXT));
        configBtn.getStyleClass().add("nx-btn");
        configBtn.setOnAction(e -> openConfig());

        HBox bar = new HBox(12, iconChip(I_NETWORK), brand, hgrow(), reportBtn, configBtn);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("nx-titlebar");
        return bar;
    }

    // CONFIG SE CONSTRUYE FRESCA EN CADA APERTURA PARA QUE CANCELAR DESCARTE LOS CAMBIOS SIN GUARDAR
    private void openConfig() {
        if (configNode != null) views.getChildren().remove(configNode);
        configNode = new ConfigView(settings, this::closeConfig, this::saveConfig).node();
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

    // ===================== ORQUESTACION DE SONDAS =====================

    private void startProbes() {
        pool.submit(() -> {
            SystemInfo.Facts f = SystemInfo.facts();
            factsLocalV4 = f.localV4();
            factsGatewayV4 = f.gatewayV4();
            factsHost = f.hostName();
            lastIdentityAt = System.currentTimeMillis();
            Platform.runLater(() -> {
                dashboard.updateFacts(f.gatewayV4(), f.gatewayV6(), f.dnsServers(), f.localV4(), f.localV6());
                // IP LOCAL EN 100.64/10 YA IMPLICA CGNAT (CRITERIO a); LA TOPOLOGIA LO CONFIRMA POR LA RUTA ASCENDENTE
                if (IpTool.isCgnat(f.localV4())) dashboard.setCgnat(Topology.CgnatCriterion.SHARED_RANGE);
            });
            startDiscovery();
        });
        pool.submit(() -> {
            IdentityProbe.Identity id = IdentityProbe.identity();
            publicAsn = id.asnV4();
            lastIdentity = id;
            lastIdentityAt = System.currentTimeMillis();
            boolean offlineAsn = IdentityProbe.offlineAsn();
            Platform.runLater(() -> {
                dashboard.updateIdentity(id.isp(), id.asnLabel(), id.publicV4(), id.publicV6());
                dashboard.updateAsnDetail(id.source(), offlineAsn);
            });
            maybeCgnatByPublic();   // CRITERIO (c): ASN DEL PRIMER PUBLICO vs ASN DE LA IP PUBLICA, AL LLEGAR LA IDENTIDAD
        });
        // HAPPY EYEBALLS (§8): CONEXIONES REALES v4/v6 A ANCLAS; ES LA SEÑAL DE EGRESO v6 DEL VEREDICTO DE DOBLE PILA
        pool.submit(() -> {
            AdapterFacts.Nic primary = SystemInfo.adapterFacts().primary();
            boolean hasGlobalV6 = primary != null && primary.hasGlobalV6();
            Eyeballs.Report eye = Eyeballs.run(hasGlobalV6);
            lastEyeballs = eye;
            DualStack.Assessment ds = DualStack.assess(primary, eye);
            lastDualStack = ds;
            lastEyeAt = System.currentTimeMillis();
            long at = lastEyeAt;
            Platform.runLater(() -> dashboard.updateDualStack(ds, eye, at));
        });
        // ADAPTADORES/RUTAS + TUNEL EN LA RUTA POR DEFECTO + PATH MTU, EN EL POOL DE BARRIDO (NO EN UN TEMPORIZADOR)
        ThreadTool.sweep().submit(() -> {
            AdapterFacts.Snapshot snap = SystemInfo.adapterFacts();
            lastAdapters = snap;
            lastAdaptersAt = System.currentTimeMillis();
            AdapterFacts.Nic primary = snap.primary();
            int mtuV4 = primary != null ? primary.mtuV4() : 0, mtuV6 = primary != null ? primary.mtuV6() : 0;
            long snapAt = lastAdaptersAt;
            Platform.runLater(() -> dashboard.updateRoutes(snap, snapAt));
            // TUNEL/VPN HONESTO (T4): ADAPTADOR DE LA RUTA POR DEFECTO ACTIVA → CATEGORIA + BUS (ROOT = VIRTUAL)
            AdapterFacts.Nic dp = PathPills.defaultPathNic(snap);
            NicHardware.NicDevice dpDev = dp != null ? NicHardware.forName(dp.description()) : null;
            String bus = dpDev != null ? dpDev.busType() : "";
            boolean resolved = dp != null;
            boolean tunnel = dp != null && PathPills.tunnelInDefaultPath(dp.category(), bus);
            String friendly = dp != null ? dp.friendly() : "";
            Platform.runLater(() -> dashboard.updateTunnel(resolved, tunnel, friendly));
            // PATH MTU HACIA UN DESTINO PUBLICO (BLOQUEANTE): AHORA SE GUARDA Y SE PINTA, ANTES SOLO LLEGABA AL LOG
            Pmtu.PathMtu pm = Pmtu.discover(settings.traceHost);
            lastPmtu = pm;
            lastPmtuAt = System.currentTimeMillis();
            LOGGER.info(IT, "Path MTU {} = {} ({})", pm.target(), pm.mtu(), pm.verdict());
            long pmAt = lastPmtuAt;
            Platform.runLater(() -> dashboard.updatePmtu(pm, mtuV4, mtuV6, pmAt));
        });
        // LECTURA UNICA DE HARDWARE (§9/§12): NIC ACTIVO (DRIVER/CONTADORES/ERRORES) + RADIO WIFI. MUESTREA ~1s, VA AL POOL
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
                dashboard.updateNic(hw.primary(), devices, year, hwAt);
                dashboard.updateWifi(hw.wifi(), hwAt);
            });
        });
        // INTERFERENCIA (§5/§10/§11): LECTURA UNICA FUERA DEL HILO FX. RootStore PRIMERO Y SU Audit ALIMENTA TlsInspect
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
            Platform.runLater(() -> dashboard.updateInterference(snap, wifi, itAt));
        });
        // ESCANEO WIFI EN LA CADENCIA DE 60s; EL TICK NO HACE NADA SI EL NIC ACTIVO NO ES INALAMBRICO
        if (wifiTask == null) wifiTask = scheduler.scheduleAtFixedRate(this::wifiTick, 60_000, 60_000, TimeUnit.MILLISECONDS);
        restartDns();
        restartPing();
    }

    // REFRESCO WIFI: SOLO CUANDO EL NIC ACTIVO ES INALAMBRICO Y NO MIDE EL ANCHO DE BANDA; TODO EL TRABAJO VA AL POOL
    private void wifiTick() {
        if (bandwidthRunning || hardwareInFlight) return;
        hardwareInFlight = true;
        pool.submit(() -> {
            try {
                AdapterFacts.Nic primary = AdapterFacts.capture().primary();
                if (primary == null || primary.category() != AdapterFacts.Category.WIFI) return;
                SystemInfo.Hardware hw = SystemInfo.hardware();
                lastHardware = hw;
                lastHardwareAt = System.currentTimeMillis();
                logHardware(hw);
                long hwAt = lastHardwareAt;
                Platform.runLater(() -> dashboard.updateWifi(hw.wifi(), hwAt));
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
        Wifi.WifiState w = hw.wifi();
        if (w.present() && w.connected() && w.link() != null) {
            Wifi.WifiLink l = w.link();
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

    // DIAGNOSTICO PROFUNDO X7 (§13) INICIADO POR EL USUARIO: CORRE FUERA DEL HILO FX Y GUARDA EL RESULTADO PARA X+1.
    // NO SE LLAMA AL ARRANCAR NI EN NINGUN TEMPORIZADOR; X+1 CONECTA EL BOTON CON SU ESCUDO UAC
    void runDeepDiagnosis() {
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
            LOGGER.info(IT, "Deep diagnosis: state={} wfpOpened={} code={}", r.state(), r.wfpEngineOpened(), r.wfpCode());
            Platform.runLater(() -> showDeepResult(r));
        });
    }

    // PINTA EL RESULTADO SIN INFERIR: ESTADO + CODIGO OBSERVADO. DECLINED/UNAVAILABLE NO SON ERRORES; FAILED SI LO ES
    private void showDeepResult(DeepDiagnosis.DeepResult r) {
        deepBtn.setDisable(false);
        deepResult.setText("");   // LAS PILDORAS Y deepWhen YA CUENTAN EL RESULTADO; LA ETIQUETA SOLO VIVE DURANTE LA CORRIDA
        dashboard.updateDeepDiagnosis(r);
    }

    // DESCUBRIMIENTO DE TOPOLOGIA CADA 60s (BARRIDO DEL /24); SE SALTA MIENTRAS MIDE EL ANCHO DE BANDA
    private void startDiscovery() {
        if (discoveryScheduled) return;
        discoveryScheduled = true;
        scheduler.scheduleAtFixedRate(this::discoverTick, 0, 60_000, TimeUnit.MILLISECONDS);
    }

    private void discoverTick() {
        String local = factsLocalV4, gw = factsGatewayV4;
        if (bandwidthRunning || discovering || local == null || local.isBlank()) return;
        discovering = true;
        pool.submit(() -> {
            try {
                Topology.discover(local, gw, this::addSubnet);
            } finally {
                discovering = false;
            }
        });
    }

    // (RE)PROGRAMA LA COMPROBACION DNS: AHORA MISMO Y LUEGO CADA MINUTO
    private void restartDns() {
        if (dnsTask != null) dnsTask.cancel(false);
        dnsTask = scheduler.scheduleAtFixedRate(this::sampleResolvers, 200, 60_000, TimeUnit.MILLISECONDS);
    }

    // COMPRUEBA CADA RESOLVER CONTRA EL HOSTNAME CONFIGURADO: SUMA EL PING DE SUS REGISTROS Y SACA EL PROMEDIO
    private void sampleResolvers() {
        if (bandwidthRunning) return;
        int timeout = settings.pingTimeoutMs;
        String host = settings.dnsHostname;
        List<String> types = settings.dnsRecords.isEmpty() ? List.of("A") : List.copyOf(settings.dnsRecords);
        List<Settings.Resolver> resolvers = List.copyOf(settings.resolvers);
        for (int i = 0; i < resolvers.size(); i++) {
            String ip = resolvers.get(i).ip();
            pool.submit(() -> {
                DnsCheck.Aggregate a = DnsCheck.check(ip, host, types, timeout);
                // TODOS FALLAN → ERROR; ALGUNO FALLA → DEGRADADO; TODOS RESPONDEN → OK
                DashboardView.DnsStatus st = a.ok() == 0 ? DashboardView.DnsStatus.ERROR
                        : a.ok() < a.total() ? DashboardView.DnsStatus.DEGRADED
                        : DashboardView.DnsStatus.OK;
                String avg = a.ok() > 0 ? Math.round(a.sumMs() / a.ok()) + " ms" : "— ms";
                String dnssec = a.dnssecMs() >= 0 ? Math.round(a.dnssecMs()) + " ms" : "— ms";
                // EMPAREJADO POR IP: UN BARRIDO TARDIO NO ESCRIBE LATENCIA EN LA FILA EQUIVOCADA TRAS EDITAR RESOLVERS
                Platform.runLater(() -> dashboard.updateResolver(ip, avg, dnssec, st));
            });
        }
        // GUARDIA §4/§4.4 EN LA MISMA CADENCIA; LAS SONDAS CARAS (DNSSEC/DoT/DoH) SOLO CADA 5 CICLOS Y AL ARRANCAR
        boolean expensive = dnsCycle++ % 5 == 0;
        pool.submit(() -> guardSweep(host, timeout, resolvers, expensive));
    }

    // INSPECCIONA CADA RESOLVER, CONSERVA LAS SEÑALES CARAS ENTRE CICLOS BARATOS Y LOGUEA SOLO CUANDO ALGO CAMBIA
    private void guardSweep(String host, int timeout, List<Settings.Resolver> resolvers, boolean expensive) {
        if (bandwidthRunning) return;
        List<DnsGuard.Health> batch = new ArrayList<>(resolvers.size());
        for (DnsGuard.Health cur: DnsGuard.sweep(resolvers, host, expensive, timeout)) {
            DnsGuard.Health prev = health.get(cur.ip());
            // EN CICLO BARATO NO SE MIDEN DNSSEC/DoT/DoH: SE ARRASTRAN LOS ULTIMOS VALORES CONOCIDOS
            DnsGuard.Health h = expensive || prev == null ? cur
                    : new DnsGuard.Health(cur.name(), cur.ip(), cur.hijack(), cur.divergent(),
                            prev.dnssecValidates(), prev.dnssecEnforces(), prev.dot(), prev.doh(), cur.hostsShadowed(), cur.stamp());
            health.put(cur.ip(), h);
            batch.add(h);
            if (guardChanged(prev, h)) {
                LOGGER.info(IT, "DNS guard {} [{}]: hijack={} divergent={} dnssec(valid={} enforce={}) dot={} doh={} hosts={}",
                        h.name(), h.ip(), h.hijack(), h.divergent(), h.dnssecValidates(), h.dnssecEnforces(),
                        h.dot(), h.doh(), h.hostsShadowed());
            }
        }
        // PILDORAS EN UN SOLO runLater CON TODO EL LOTE (COALESCED); LA VISTA LO EMPAREJA POR IP DE RESOLVER
        // EL TITULAR DE INTERFERENCIA SE ACTUALIZA EN LA CADENCIA DNS, NO CONGELADO EN EL DISPARO UNICO
        // NULO MIENTRAS EL BARRIDO NO DEVUELVA NADA: EL TITULAR NO PUEDE AFIRMAR "SIN MANIPULACION" SIN HABER MEDIDO
        Boolean dnsManipulation = null;
        for (DnsGuard.Health h: batch) dnsManipulation = Boolean.TRUE.equals(dnsManipulation) || h.hijack() || h.divergent();
        Interference it = lastInterference;
        Boolean dnsFlag = dnsManipulation;
        Platform.runLater(() -> {
            dashboard.updateDnsHealth(batch);
            dashboard.updateInterferenceHeadline(it != null ? it.tls().overall() : null, dnsFlag);
        });
    }

    // ¿CAMBIO ALGUNA SEÑAL DE SALUD FRENTE AL CICLO ANTERIOR? (PRIMERA VEZ SIEMPRE ES CAMBIO)
    private static boolean guardChanged(DnsGuard.Health a, DnsGuard.Health b) {
        return a == null || a.hijack() != b.hijack() || a.divergent() != b.divergent()
                || a.dnssecValidates() != b.dnssecValidates() || a.dnssecEnforces() != b.dnssecEnforces()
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
        if (bandwidthRunning || pingInFlight) return;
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
            InetAddress target = Family.resolve(settings.pingHost, "IPv6".equalsIgnoreCase(settings.pingFamily));
            rtt = Ping.rtt(target, Math.max(200, settings.pingTimeoutMs));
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
        if (good < 2) return;

        double[] series = new double[good];
        int k = 0;
        for (double v: pingWindow) if (v >= 0) series[k++] = v;

        int avg = (int) Math.round(sum / good);
        int jitter = (int) Math.round((max - min) / 2);
        int loss = (int) Math.round(100.0 * (total - good) / total);
        int lastMs = (int) Math.round(last), minMs = (int) Math.round(min), maxMs = (int) Math.round(max);
        // PUBLICA UNA FOTO INMUTABLE PARA EL REPORTE (series ES NUEVO CADA MUESTREO, NO ALIAS DE pingWindow)
        lastPing = new PingStats(lastMs, minMs, avg, maxMs, jitter, loss, series);
        lastPingAt = System.currentTimeMillis();
        Platform.runLater(() -> dashboard.updatePing(lastMs, minMs, avg, maxMs, jitter, loss, series));
    }

    private void runTrace() {
        // GATE DE EXCLUSIVIDAD: NO SE TRAZA MIENTRAS MIDE EL ANCHO DE BANDA (SU FIN LA DISPARA)
        if (tracing || bandwidthRunning) return;
        tracing = true;
        traceHops.clear();
        dashboard.updateTrace(List.of(), "→ " + settings.traceHost + " · analizando…");
        String host = settings.traceHost;
        boolean ipv6 = "IPv6".equalsIgnoreCase(settings.traceFamily);
        traceV4Mapped = ipv6 && IpTool.isV4Literal(host);
        // v4-EN-v6: tracert -6 CONTRA UNA v4-MAPEADA NO RUTEA; SE HACE -4 REAL Y SE PINTA COMO ::ffff: EN mapHops
        boolean flag6 = ipv6 && !traceV4Mapped;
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

    // ALIMENTA LA CADENA ASCENDENTE CON LA TRAZA DEL USUARIO SI SIRVE (IPv4 A DESTINO PUBLICO), O UNA TRAZA v4 SILENCIOSA A 1.1.1.1
    private void feedTopology(List<String> ips) {
        boolean ipv6 = "IPv6".equalsIgnoreCase(settings.traceFamily);
        boolean privateV4 = IpTool.isV4Literal(settings.traceHost) && IpTool.isPrivate(settings.traceHost);
        boolean suitable = !ipv6 && !IpTool.isV6Literal(settings.traceHost) && !privateV4;
        if (suitable && !ips.isEmpty()) {
            emitUpstream(ips);
            return;
        }
        pool.submit(() -> {
            List<String> silent = new ArrayList<>();
            try {
                Traceroute.trace("1.1.1.1", 12, false, false, h -> {
                    if (h.ok() && h.ip() != null && !h.ip().isBlank()) silent.add(h.ip());
                });
            } catch (IllegalStateException | IOException e) {
                LOGGER.debug(IT, "topology traceroute failed", e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            emitUpstream(silent);
        });
    }

    private void emitUpstream(List<String> hopIps) {
        Topology.Upstream up = Topology.emitUpstream(factsGatewayV4, hopIps, this::addSubnet);
        egressAsn = up.egressAsn();
        privateLevels = up.privateLevels();
        lastIdentityAt = System.currentTimeMillis();
        // CADA CRITERIO CGNAT DE LA TRAZA (a/b) SE ENRUTA CON SU EVIDENCIA; NUNCA UN BOOLEANO SIN MOTIVO
        for (Topology.CgnatCriterion c: up.reasons()) Platform.runLater(() -> dashboard.setCgnat(c));
        if (up.egressAsn() != null) Platform.runLater(() -> dashboard.updateEgressAsn(up.egressAsn().label()));
        maybeCgnatByPublic();
    }

    // CRITERIO CGNAT (c): EL PRIMER SALTO PUBLICO ESTA EN EL MISMO AS QUE LA IP PUBLICA, CON CAPA PRIVADA POR ENCIMA
    private void maybeCgnatByPublic() {
        if (Topology.cgnatByAsn(privateLevels, egressAsn, publicAsn)) {
            Platform.runLater(() -> dashboard.setCgnat(Topology.CgnatCriterion.SAME_ASN));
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
        if (measuring) return;
        // PULSAR EL BOTON ES LA ACCION EXPLICITA QUE CONCEDE EL CONSENTIMIENTO; EL SELLO ACOTA LA CADENCIA AUTOMATICA
        settings.bwConsent = true;
        settings.bwLastRunAt = System.currentTimeMillis();
        settings.save();
        measuring = true;
        bandwidthRunning = true;
        dashboard.bwRefresh.setDisable(true);
        dashboard.setBandwidthNote(Settings.BW_ATTRIBUTION);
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
        // BUFFERBLOAT (§7 EXT.): MUESTREA LATENCIA BAJO CARGA DENTRO DE LA VENTANA EXCLUSIVA (EXCEPCION AL GATE)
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
            public void progress(boolean upload, double mbps) {
                bloat.phase(upload ? Bufferbloat.Phase.UPLOAD : Bufferbloat.Phase.DOWNLOAD);
                // LATENCIA BAJO CARGA EN VIVO: LA ULTIMA MUESTRA DEL MUESTREADOR DE BUFFERBLOAT (VACIO SIN ICMP)
                int rtt = bloat.lastMs();
                String ping = rtt >= 0 ? "ping " + rtt + " ms" : "";
                Platform.runLater(() -> dashboard.updateBandwidth(mbps, upload, upload ? "SUBIDA" : "DESCARGA",
                        ping, upload ? "Midiendo subida…" : "Midiendo descarga…"));
            }

            @Override
            public void finished(double dl, double ul, double jitter) {
                Bufferbloat.Result r = bloat.finish();
                lastBloat = r;
                lastBloatAt = System.currentTimeMillis();
                // RETIENE EL RESULTADO DE ANCHO DE BANDA (ANTES SE PINTABA Y SE DESCARTABA)
                lastBandwidth = new BandwidthResult(dl, ul, jitter, true, "");
                lastBandwidthAt = System.currentTimeMillis();
                LOGGER.info(IT, "Bufferbloat {} baseline={}ms downBloat={}ms upBloat={}ms p95Down={}ms p95Up={}ms upload={}",
                        r.grade(), r.baselineMs(), r.downBloatMs(), r.upBloatMs(), r.p95Down(), r.p95Up(), r.upPresent());
                long at = lastBloatAt;
                Platform.runLater(() -> {
                    // LA AGUJA BAJA A CERO Y ABAJO SE MUESTRAN LAS VELOCIDADES RESULTANTES
                    dashboard.updateBandwidth(0, false, "COMPLETADO", "", "Completado");
                    dashboard.setBandwidthResults(NetTool.rateLine(dl), NetTool.rateLine(ul), Math.round(jitter) + " ms");
                    // LA NOTA DE BUFFERBLOAT VA ACOMPAÑADA DE LA CARGA MEDIDA (LA SUBIDA VIENE LIMITADA POR EL SERVIDOR)
                    dashboard.updateBufferbloat(r, NetTool.rateLine(dl), NetTool.rateLine(ul), at);
                    dashboard.bwRefresh.setDisable(false);
                });
                onBandwidthDone();
            }

            @Override
            public void failed(String reason) {
                Bufferbloat.Result r = bloat.finish();   // DETIENE EL MUESTREADOR LIMPIAMENTE AUNQUE LA PRUEBA ABORTE
                lastBloat = r;
                lastBloatAt = System.currentTimeMillis();
                // ESTADO FALLIDO HONESTO: SIN VELOCIDADES (NaN -> null EN EL JSON), CON EL MOTIVO
                lastBandwidth = new BandwidthResult(Double.NaN, Double.NaN, Double.NaN, false, reason);
                lastBandwidthAt = System.currentTimeMillis();
                long at = lastBloatAt;
                Platform.runLater(() -> {
                    dashboard.updateBandwidth(0, false, "ERROR", "", "Error");
                    dashboard.updateBufferbloat(r, "—", "—", at);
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
    private void addSubnet(Topology.Subnet s) {
        List<DashboardView.DeviceRow> rows = new ArrayList<>();
        for (Topology.Host h: s.hosts()) rows.add(hostRow(h));
        // LA RUTA ASCENDENTE NO TIENE CIDR REAL: SE MUESTRA LA ETIQUETA, Y EL CGNAT SE ANOTA EN LA PESTAÑA
        String label = s.cgnat() ? s.label() + " · CGNAT" : s.label();
        String cidr = s.cidr() == null || s.cidr().isBlank() ? label : s.cidr();
        String glyph = subnetGlyph(s.kind());
        Platform.runLater(() -> dashboard.upsertSubnet(cidr, label, glyph, rows));
        // RETENCION DEL MODELO: MISMAS SEMILLAS QUE ALIMENTAN LA UI, PARA QUE EL REPORTE NO RASPE EL DASHBOARD
        List<TopoSeed> seeds = new ArrayList<>(s.hosts().size());
        for (Topology.Host h: s.hosts()) {
            String mac = h.mac() == null || h.mac().isBlank() ? "" : h.mac();
            seeds.add(new TopoSeed(h.ip(), mac, h.router(), DeviceKind.classify(null, null, h.router()).label(),
                    h.v6(), h.v6Local()));
        }
        topology.upsert(cidr, label, glyph, seeds);
        // EL BADGE CGNAT LO ENRUTA emitUpstream CON SU CRITERIO (a/b); AQUI NO SE FIJA UN BOOLEANO SIN MOTIVO

        // FABRICANTE (OUI) Y NOMBRE (DNS INVERSO) POR FILA: SOLO LOS CAMPOS RESUELTOS; LA FUSION VIVE EN updateDeviceRows.
        // EL LOTE SE PUBLICA EN UN SOLO runLater (COMO LAS PILDORAS DNS): 500 DISPOSITIVOS ERAN 500 SALTOS AL HILO FX
        List<DashboardView.DeviceFacts> batch = Collections.synchronizedList(new ArrayList<>(s.hosts().size()));
        CountDownLatch pending = new CountDownLatch(s.hosts().size());
        for (Topology.Host h: s.hosts()) {
            enrich.submit(() -> {
                try {
                    String vendor = h.mac() == null || h.mac().isBlank() ? null : Oui.vendor(h.mac());
                    String host = SystemInfo.reverseName(h.ip());
                    if (vendor == null && host == null) return;
                    DeviceKind kind = DeviceKind.classify(vendor, host, h.router());
                    String name = host != null ? host : h.ip();
                    // MISMA FUSION QUE LA UI, RETENIDA EN EL MODELO PARA EL REPORTE
                    topology.enrich(cidr, h.ip(), name, kind.label(), vendor);
                    batch.add(new DashboardView.DeviceFacts(h.ip(), Fluent.glyphFor(kind),
                            h.router() ? ACCENT_300 : N300, name, kind.label(), vendor != null ? vendor : "—"));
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

    private DashboardView.DeviceRow hostRow(Topology.Host h) {
        String mac = h.mac() == null || h.mac().isBlank() ? "—" : h.mac();
        DeviceKind kind = DeviceKind.classify(null, null, h.router());
        String v6 = h.v6().isBlank() ? "—" : h.v6();
        String v6Local = h.v6Local().isBlank() ? "—" : h.v6Local();
        return new DashboardView.DeviceRow(Fluent.glyphFor(kind), h.router() ? ACCENT_300 : N300,
                h.ip(), kind.label(), "—", h.ip(), v6, v6Local, mac, "En línea", GREEN);
    }

    private static String subnetGlyph(Topology.Kind kind) {
        return switch (kind) {
            case PRIMARY_DHCP -> I_NETWORK;
            case SECONDARY_ROUTER, UPSTREAM_ROUTER -> I_ROUTE;
            case ONT -> I_STREAM;
            case ONT_EGRESS -> I_GLOBE;
        };
    }

    private List<String[]> mapHops() {
        List<String[]> rows = new ArrayList<>();
        for (Traceroute.Hop h: traceHops) {
            // EN MODO v4-EN-v6, LOS SALTOS v4 SE MUESTRAN COMO ::ffff:a.b.c.d PARA REFLEJAR EL MODO
            String ip = h.ip();
            if (h.ok() && traceV4Mapped && IpTool.isV4Literal(ip)) ip = "::ffff:" + ip;
            rows.add(new String[]{
                    Integer.toString(h.n()), h.ok() ? GREEN : N600,
                    h.ok() ? ip : "· · ·", h.ok() ? h.host() : "sin respuesta", h.ms()});
        }
        return rows;
    }
}
