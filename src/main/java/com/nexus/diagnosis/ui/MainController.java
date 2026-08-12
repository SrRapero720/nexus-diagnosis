package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.net.Bandwidth;
import com.nexus.diagnosis.net.DeviceKind;
import com.nexus.diagnosis.net.DnsCheck;
import com.nexus.diagnosis.net.Family;
import com.nexus.diagnosis.net.Oui;
import com.nexus.diagnosis.net.Ping;
import com.nexus.diagnosis.net.SystemInfo;
import com.nexus.diagnosis.net.Topology;
import com.nexus.diagnosis.net.Traceroute;
import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.ui.Fluent.ACCENT_300;
import static com.nexus.diagnosis.ui.Fluent.GREEN;
import static com.nexus.diagnosis.ui.Fluent.I_GLOBE;
import static com.nexus.diagnosis.ui.Fluent.I_NETWORK;
import static com.nexus.diagnosis.ui.Fluent.I_ROUTE;
import static com.nexus.diagnosis.ui.Fluent.I_SETTING;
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
    @FXML private StackPane root;

    private final Settings settings = Settings.get();
    private final StackPane views = new StackPane();
    private DashboardView dashboard;
    private Node dashNode;
    private Node configNode;

    // SONDAS: POOL PARA TAREAS PUNTUALES Y UN PROGRAMADOR PARA EL MUESTREO DE PING (HILOS DAEMON)
    private final ExecutorService pool = Executors.newFixedThreadPool(4, daemon("nexus-probe"));
    // ENRIQUECIMIENTO DE DISPOSITIVOS (OUI + DNS INVERSO): APARTE DEL POOL PORQUE EL PTR PUEDE BLOQUEAR SEGUNDOS
    private final ExecutorService enrich = Executors.newFixedThreadPool(6, daemon("nexus-enrich"));
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(daemon("nexus-ping"));
    private final Deque<Double> pingWindow = new ArrayDeque<>();
    private final List<Traceroute.Hop> traceHops = new ArrayList<>();
    private final List<DashboardView.Subnet> subnetModel = new ArrayList<>();
    private volatile boolean traceV4Mapped;
    private volatile ScheduledFuture<?> pingTask;
    private volatile ScheduledFuture<?> dnsTask;
    private volatile boolean tracing;
    private volatile boolean measuring;

    @FXML
    private void initialize() {
        dashboard = new DashboardView();
        dashNode = dashboard.node();
        views.getChildren().add(dashNode);

        // LA UI LLENA LA VENTANA DE BORDE A BORDE (SIN ISLA NI MARGEN)
        VBox frame = new VBox(titleBar(), views);
        frame.getStyleClass().add("window-frame");
        VBox.setVgrow(views, Priority.ALWAYS);
        root.getChildren().add(frame);

        dashboard.setPingTarget(settings.pingHost);
        dashboard.setTraceTarget(settings.traceHost);
        dashboard.traceRefresh.setOnAction(e -> runTrace());
        dashboard.bwRefresh.setOnAction(e -> runBandwidth());

        startProbes();
        // PRUEBAS REALES AL ARRANCAR, SIN DEMOS: TRACEROUTE Y ANCHO DE BANDA
        runTrace();
        runBandwidth();

        // ATAJO DE VERIFICACION / SOPORTE
        if ("config".equalsIgnoreCase(System.getenv("NEXUS_VIEW"))) openConfig();

        LOGGER.info("Dashboard UI built");
    }

    private HBox titleBar() {
        VBox brand = new VBox(styled("Nexus Diagnosis", "card-title"),
                styled("Diagnóstico de internet y red local", "sub"));

        Button configBtn = new Button("Configuración");
        configBtn.setGraphic(icon(I_SETTING, 14, TEXT));
        configBtn.getStyleClass().add("btn");
        configBtn.setOnAction(e -> openConfig());

        HBox bar = new HBox(12, iconChip(I_NETWORK), brand, hgrow(), configBtn);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("titlebar");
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
        restartDns();
        restartPing();
        closeConfig();
    }

    // ===================== ORQUESTACION DE SONDAS =====================

    private void startProbes() {
        pool.submit(() -> {
            SystemInfo.Facts f = SystemInfo.facts();
            Platform.runLater(() -> {
                dashboard.updateFacts(f.gatewayV4(), f.dnsServers(), f.localV4(), f.localV6());
                // IP LOCAL EN 100.64/10 YA IMPLICA CGNAT; LA TOPOLOGIA LO CONFIRMA POR LA RUTA ASCENDENTE
                if (Topology.isCgnat(f.localV4())) dashboard.setCgnat(true);
            });
            // DESCUBRIMIENTO DE TOPOLOGIA (BARRIDO + SECUNDARIAS): NECESITA LA IP LOCAL Y EL GATEWAY RESUELTOS
            Thread topo = new Thread(() -> Topology.discover(f.localV4(), f.gatewayV4(), this::addSubnet), "nexus-topology");
            topo.setDaemon(true);
            topo.start();
        });
        pool.submit(() -> {
            SystemInfo.Identity id = SystemInfo.identity();
            Platform.runLater(() -> dashboard.updateIdentity(id.isp(), id.asn(), id.publicV4(), id.publicV6()));
        });
        restartDns();
        restartPing();
    }

    // (RE)PROGRAMA LA COMPROBACION DNS: AHORA MISMO Y LUEGO CADA MINUTO
    private void restartDns() {
        if (dnsTask != null) dnsTask.cancel(false);
        dnsTask = scheduler.scheduleAtFixedRate(this::sampleResolvers, 200, 60_000, TimeUnit.MILLISECONDS);
    }

    // COMPRUEBA CADA RESOLVER CONTRA EL HOSTNAME CONFIGURADO: SUMA EL PING DE SUS REGISTROS Y SACA EL PROMEDIO
    private void sampleResolvers() {
        int timeout = settings.pingTimeoutMs;
        String host = settings.dnsHostname;
        List<String> types = settings.dnsRecords.isEmpty() ? List.of("A") : List.copyOf(settings.dnsRecords);
        List<Settings.Resolver> resolvers = List.copyOf(settings.resolvers);
        for (int i = 0; i < resolvers.size(); i++) {
            int idx = i;
            String ip = resolvers.get(i).ip();
            pool.submit(() -> {
                DnsCheck.Aggregate a = DnsCheck.check(ip, host, types, timeout);
                // TODOS FALLAN → ERROR; ALGUNO FALLA → DEGRADADO; TODOS RESPONDEN → OK
                DashboardView.DnsStatus st = a.ok() == 0 ? DashboardView.DnsStatus.ERROR
                        : a.ok() < a.total() ? DashboardView.DnsStatus.DEGRADED
                        : DashboardView.DnsStatus.OK;
                String avg = a.ok() > 0 ? Math.round(a.sumMs() / a.ok()) + " ms" : "— ms";
                Platform.runLater(() -> dashboard.updateResolver(idx, avg, st));
            });
        }
    }

    // (RE)ARRANCA EL MUESTREO PERIODICO CON EL INTERVALO ACTUAL Y LA VENTANA LIMPIA
    private void restartPing() {
        if (pingTask != null) pingTask.cancel(false);
        pingWindow.clear();
        long interval = Math.max(200, settings.pingIntervalMs);
        pingTask = scheduler.scheduleAtFixedRate(this::samplePing, 300, interval, TimeUnit.MILLISECONDS);
    }

    // MUESTREO DE LATENCIA: SOLO EN EL HILO DEL PROGRAMADOR, POR ESO EL DEQUE NO NECESITA SINCRONIZACION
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
        Platform.runLater(() -> dashboard.updatePing(lastMs, minMs, avg, maxMs, jitter, loss, series));
    }

    private void runTrace() {
        if (tracing) return;
        tracing = true;
        traceHops.clear();
        String host = settings.traceHost;
        boolean ipv6 = "IPv6".equalsIgnoreCase(settings.traceFamily);
        traceV4Mapped = ipv6 && Family.isV4Literal(host);
        // v4-EN-v6: tracert -6 CONTRA UNA v4-MAPEADA NO RUTEA; SE HACE -4 REAL Y SE PINTA COMO ::ffff: EN mapHops
        boolean flag6 = ipv6 && !traceV4Mapped;
        dashboard.traceRefresh.setDisable(true);
        dashboard.updateTrace(List.of(), "→ " + host + " · analizando…");

        pool.submit(() -> {
            try {
                Traceroute.trace(host, settings.traceMaxHops, settings.traceResolve, flag6, hop -> {
                    traceHops.add(hop);
                    List<String[]> rows = mapHops();
                    Platform.runLater(() -> dashboard.updateTrace(rows, "→ " + host + " · " + rows.size() + " saltos"));
                });
            } catch (IllegalStateException | IOException e) {
                LOGGER.warn("traceroute failed", e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                tracing = false;
                Platform.runLater(() -> dashboard.traceRefresh.setDisable(false));
            }
        });
    }

    private void runBandwidth() {
        if (measuring) return;
        measuring = true;
        dashboard.bwRefresh.setDisable(true);
        dashboard.updateBandwidth(0, false, "DESCARGA", "", "Preparando…");

        Bandwidth.Target target = bandwidthTarget();
        boolean ipv6 = "IPv6".equalsIgnoreCase(settings.bwFamily);
        pool.submit(() -> Bandwidth.run(new Bandwidth.Listener() {
            @Override
            public void progress(boolean upload, double mbps) {
                Platform.runLater(() -> dashboard.updateBandwidth(mbps, upload, upload ? "SUBIDA" : "DESCARGA",
                        "", upload ? "Midiendo subida…" : "Midiendo descarga…"));
            }

            @Override
            public void finished(double dl, double ul, double jitter) {
                measuring = false;
                Platform.runLater(() -> {
                    // LA AGUJA BAJA A CERO Y ABAJO SE MUESTRAN LAS VELOCIDADES RESULTANTES
                    dashboard.updateBandwidth(0, false, "COMPLETADO", "", "Completado");
                    dashboard.setBandwidthResults(fmtLine(dl), fmtLine(ul), Math.round(jitter) + " ms");
                    dashboard.bwRefresh.setDisable(false);
                });
            }

            @Override
            public void failed(String reason) {
                measuring = false;
                Platform.runLater(() -> {
                    dashboard.updateBandwidth(0, false, "ERROR", "", "Error");
                    dashboard.bwRefresh.setDisable(false);
                });
            }
        }, target, settings.bwDurationSec, ipv6));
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

    // CADA SUBRED DESCUBIERTA SE AÑADE Y SE PINTA; LUEGO OUI + DNS INVERSO REFRESCAN Y RECLASIFICAN CADA FILA
    private void addSubnet(Topology.Subnet s) {
        List<String[]> rows = new ArrayList<>();
        for (Topology.Host h: s.hosts()) rows.add(hostRow(h));
        // LA RUTA ASCENDENTE NO TIENE CIDR REAL: SE MUESTRA LA ETIQUETA, Y EL CGNAT SE ANOTA EN LA PESTAÑA
        String label = s.cgnat() ? s.label() + " · CGNAT" : s.label();
        String cidr = s.cidr() == null || s.cidr().isBlank() ? label : s.cidr();
        synchronized (subnetModel) {
            subnetModel.add(new DashboardView.Subnet(cidr, label, subnetGlyph(s.kind()), rows));
        }
        emitSubnets();
        // CGNAT EN LA RUTA ASCENDENTE → BADGE EN LA IPv4 DE LA FRANJA DE IDENTIDAD
        if (s.cgnat()) Platform.runLater(() -> dashboard.setCgnat(true));

        // FABRICANTE (OUI) Y NOMBRE (DNS INVERSO) POR FILA, EN PARALELO
        for (int i = 0; i < s.hosts().size(); i++) {
            Topology.Host h = s.hosts().get(i);
            int idx = i;
            enrich.submit(() -> {
                String rawVendor = h.mac() == null || h.mac().isBlank() ? null : Oui.vendor(h.mac());
                String vendor = rawVendor == null || rawVendor.isBlank() ? null : rawVendor;
                String host = SystemInfo.reverseName(h.ip());
                if (vendor == null && host == null) return;
                if (vendor != null) rows.get(idx)[4] = vendor;
                if (host != null) rows.get(idx)[2] = host;
                // TIPO E ICONO SEGUN FABRICANTE Y HOSTNAME YA CONOCIDOS
                DeviceKind kind = DeviceKind.classify(vendor, host, h.router());
                rows.get(idx)[0] = Fluent.glyphFor(kind);
                rows.get(idx)[3] = kind.label();
                emitSubnets();
            });
        }
    }

    // SNAPSHOT PROFUNDO AL HILO FX: LAS TAREAS OUI MUTAN LAS FILAS EN PARALELO
    private void emitSubnets() {
        List<DashboardView.Subnet> snapshot = new ArrayList<>();
        synchronized (subnetModel) {
            for (DashboardView.Subnet vm: subnetModel) {
                List<String[]> rows = new ArrayList<>(vm.devices().size());
                for (String[] r: vm.devices()) rows.add(r.clone());
                snapshot.add(new DashboardView.Subnet(vm.cidr(), vm.kind(), vm.glyph(), rows));
            }
        }
        Platform.runLater(() -> dashboard.setSubnets(snapshot));
    }

    private String[] hostRow(Topology.Host h) {
        String mac = h.mac() == null || h.mac().isBlank() ? "—" : h.mac();
        DeviceKind kind = DeviceKind.classify(null, null, h.router());
        return new String[]{
                Fluent.glyphFor(kind), h.router() ? ACCENT_300 : N300,
                h.ip(), kind.label(), "—", h.ip(), "—", "—", mac, "En línea", GREEN};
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
            if (h.ok() && traceV4Mapped && Family.isV4Literal(ip)) ip = "::ffff:" + ip;
            rows.add(new String[]{
                    Integer.toString(h.n()), h.ok() ? GREEN : N600,
                    h.ok() ? ip : "· · ·", h.ok() ? "" : "sin respuesta", h.ms()});
        }
        return rows;
    }

    private static String[] fmt(double mbps) {
        if (mbps >= 1000) return new String[]{String.format(Locale.US, "%.2f", mbps / 1000), "Gbps"};
        return new String[]{Long.toString(Math.round(mbps)), "Mbps"};
    }

    private static String fmtLine(double mbps) {
        String[] f = fmt(mbps);
        return f[0] + " " + f[1];
    }

    private static ThreadFactory daemon(String name) {
        return r -> {
            Thread t = new Thread(r, name);
            t.setDaemon(true);
            return t;
        };
    }
}
