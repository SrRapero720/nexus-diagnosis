package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.History;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.NetfixResult;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.PrinterReport;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.ui.components.DeviceTable;
import mx.nexus.diagnosis.ui.components.HistoryChart;
import mx.nexus.diagnosis.ui.components.HistoryPane;
import mx.nexus.diagnosis.ui.components.NetfixPane;
import mx.nexus.diagnosis.ui.components.PrinterPane;
import mx.nexus.diagnosis.ui.components.ToolsView;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;
import mx.nexus.diagnosis.ui.screens.DashboardScreen.View;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javafx.application.Platform;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Hyperlink;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.ToggleButton;
import javafx.scene.SnapshotParameters;
import javafx.scene.image.WritableImage;
import javafx.scene.input.MouseButton;
import javafx.scene.input.MouseEvent;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica la página Herramientas: Netfix, diagnóstico de impresoras, historial y su gráfica de tiempo real. */
@DisplayName("Página Herramientas")
public class ToolsViewTest {
    private static final Adapter NIC = new Adapter("Ethernet", "", null, "fixture", Adapter.Category.ETHERNET, true, 6, 7, 7, 0, 0,
            1500, 1500, 10, 10, false, null, "", List.of(), List.of(), List.of(), List.of(), null, null, false, false);
    private static final long MINUTE_MS = 60_000;

    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Test
    @DisplayName("Las tarjetas se reacomodan: historial a todo el ancho y una columna en ventanas estrechas")
    void cardsReflowWithTheWidth() throws Exception {
        fx(() -> {
            ToolsView tools = new ToolsView();
            GridPane grid = tools.node();
            tools.reflow(1300);
            assertEquals(3, GridPane.getColumnSpan(tools.history().node()));
            assertEquals(1, GridPane.getRowIndex(tools.netfix().node()));
            assertEquals(2, GridPane.getColumnSpan(tools.printer().node()));
            tools.reflow(560);
            assertEquals(List.of(0, 1, 2), List.of(GridPane.getRowIndex(tools.history().node()), GridPane.getRowIndex(tools.netfix().node()),
                    GridPane.getRowIndex(tools.printer().node())));
            assertEquals(1, grid.getColumnConstraints().size());
            return null;
        });
    }

    @Nested
    @DisplayName("Netfix")
    class Netfix {
        @Test
        @DisplayName("DNS y Winsock vienen encendidos, sin pasos no ejecuta y el resultado avisa del reinicio")
        void defaultsPlanAndResult() throws Exception {
            fx(() -> {
                NetfixPane pane = new NetfixPane();
                AtomicReference<NetfixPane.Plan> requested = new AtomicReference<>();
                pane.action(requested::set);
                Button run = (Button) pane.node().lookup("#netfix-run");
                run.fire();
                assertEquals(new NetfixPane.Plan(true, false, true), requested.get());
                assertTrue(requested.get().effects().getLast().contains("reiniciar"));
                for (String id: List.of("#netfix-dns", "#netfix-winsock")) ((ToggleButton) pane.node().lookup(id)).fire();
                assertTrue(run.isDisabled(), "with every step off there is nothing to run");
                pane.running(true);
                assertEquals("Ejecutando…", run.getText());
                pane.result(new NetfixResult(List.of(new NetfixResult.Step("Caché DNS", true, 0, "Caché del resolvedor DNS vaciada."),
                        new NetfixResult.Step("Catálogo de Winsock", true, 0, "Catálogo de Winsock restablecido.")), true));
                List<String> texts = texts(pane.node());
                assertTrue(texts.containsAll(List.of("Caché DNS", "Catálogo de Winsock", "Reinicia el equipo para terminar de restablecer Winsock.")), texts.toString());
                assertEquals("Ejecutar", run.getText());
                return null;
            });
        }
    }

    @Nested
    @DisplayName("Diagnóstico de impresoras")
    class Printer {
        @Test
        @DisplayName("Las impresoras van primero con su nombre y el resto después por IP")
        void printersLeadTheCandidates() throws Exception {
            fx(() -> {
                PrinterPane pane = new PrinterPane();
                @SuppressWarnings("unchecked") ComboBox<PrinterPane.Candidate> target = (ComboBox<PrinterPane.Candidate>) pane.node().lookup("#printer-target");
                assertTrue(target.isDisabled(), "without a snapshot there is nothing to diagnose");
                ServiceInfo announced = new ServiceInfo("Oficina", "", "HP LaserJet M404", "HP", true, List.of(), "IPP");
                Segment lan = new Segment("lan:7:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "Router", Segment.Kind.PRIMARY_DHCP,
                        Segment.Layout.CHAIN, 0, List.of(device("192.168.1.20", null, "pc.local", HostEvidence.NONE),
                        device("192.168.1.90", DeviceKind.PRINTER, "", HostEvidence.NONE.withServices(announced)),
                        device("192.168.1.5", null, "", HostEvidence.NONE)), "", "");
                pane.network(new Computer(1, 1, List.of(new Computer.Link(NIC, List.of(lan), List.of()))));
                assertEquals(List.of("192.168.1.90 · Oficina", "192.168.1.5", "192.168.1.20 · pc.local"),
                        target.getItems().stream().map(Object::toString).toList());
                assertTrue(target.getItems().getFirst().printer());
                assertEquals("lan:7:192.168.1.0/24", target.getValue().segment());
                AtomicReference<PrinterPane.Candidate> asked = new AtomicReference<>();
                List<String> opened = new ArrayList<>();
                pane.actions(asked::set, () -> {}, opened::add);
                ((Button) pane.node().lookup("#printer-diagnose")).fire();
                assertEquals(Ip.parse("192.168.1.90"), asked.get().ip());
                pane.running(asked.get());
                assertTrue(pane.node().lookup("#printer-diagnose").isDisabled());
                assertTrue(pane.node().lookup("#printer-cancel").isVisible());
                return null;
            });
        }

        @Test
        @DisplayName("El informe muestra identidad, protocolos, consumibles y recomendaciones con su enlace")
        void reportShowsEverySection() throws Exception {
            fx(() -> {
                PrinterPane pane = new PrinterPane();
                List<String> opened = new ArrayList<>();
                pane.actions(candidate -> {}, () -> {}, opened::add);
                pane.report(new PrinterReport(Ip.parse("192.168.1.90"), 1, "HP", "HP LaserJet M404", "Oficina", "002.2307A", "VNB3K12345",
                        State.GOOD, "Lista", List.of(), List.of(new PrinterReport.Supply("Tóner negro", 5), new PrinterReport.Supply("Tambor", -1)),
                        List.of(new PrinterReport.Probe("IPP", 631, State.AMBER, "Responde sin cifrar"),
                                new PrinterReport.Probe("Telnet", 23, State.BAD, "Puerto abierto"),
                                new PrinterReport.Probe("NetBIOS/WINS", 137, State.AMBER, "Responde su nombre NetBIOS")),
                        List.of(new PrinterReport.Advice(State.BAD, "Desactiva Telnet.", "https://www.hp.com/us-en/shop/tech-takes/how-to-secure-home-printer-from-hackers"),
                                new PrinterReport.Advice(State.AMBER, "Desactiva NetBIOS/WINS si no lo usas.", ""))));
                ThemeTest.scene(new StackPane(pane.node()), 560, 900);
                List<String> texts = texts(pane.node());
                assertTrue(texts.containsAll(List.of("HP LaserJet M404", "Lista", "IPP", "631", "Expuesto", "Tóner negro", "5 %", "Sin dato",
                        "Urgente", "Desactiva Telnet.", "Recomendado")), texts.toString());
                assertTrue(pane.node().lookup("#printer-supplies").lookup(".nx-supply").getStyleClass().contains("nx-state-bad"),
                        "a 5 % supply paints its bar red");
                List<Hyperlink> links = pane.node().lookupAll(".nx-link").stream().map(Hyperlink.class::cast).toList();
                assertEquals(1, links.size(), "an advice without documentation has no link");
                links.getFirst().fire();
                assertEquals(List.of("https://www.hp.com/us-en/shop/tech-takes/how-to-secure-home-printer-from-hackers"), opened);
                ThemeTest.snapshot(pane.node(), "tools-printer-report-560");
                pane.failed("La IP elegida no es un equipo interno de esta red.");
                assertTrue(texts(pane.node()).contains("La IP elegida no es un equipo interno de esta red."));
                return null;
            });
        }
    }

    @Nested
    @DisplayName("Historial")
    class HistoryCard {
        @Test
        @DisplayName("Sin historial guardado señala el escáner persistente")
        void emptyHistoryPointsToTheScanner() throws Exception {
            fx(() -> {
                HistoryPane pane = new HistoryPane();
                pane.show(new History.Span(0, 0), new History(0, HistoryPane.WINDOW_MS, List.of(), List.of(), List.of()));
                Node empty = pane.node().lookupAll(".nx-info-box").stream().filter(box -> box.getParent().isVisible() && box.isVisible())
                        .findFirst().orElseThrow();
                assertTrue(((Label) empty).getText().contains("escáner persistente"));
                assertTrue(pane.node().lookup("#history-previous").isDisabled());
                return null;
            });
        }

        @Test
        @DisplayName("Una ventana con datos lista sus eventos por fecha, resume y navega de 12 en 12 horas")
        void windowListsEventsAndNavigates() throws Exception {
            fx(() -> {
                HistoryPane pane = new HistoryPane();
                List<long[]> loads = new ArrayList<>();
                pane.loader((from, to) -> loads.add(new long[]{from, to}));
                pane.shown(true);
                assertEquals(1, loads.size(), "showing the card loads its window");
                assertEquals(HistoryPane.WINDOW_MS, loads.getFirst()[1] - loads.getFirst()[0]);
                long to = loads.getFirst()[1], from = loads.getFirst()[0];
                History window = history(from, to);
                pane.show(new History.Span(from - HistoryPane.WINDOW_MS, to), window);
                ThemeTest.scene(new StackPane(pane.node()), 1320, 700);
                List<String> texts = texts(pane.node());
                assertTrue(texts.contains("Pico") && texts.contains("Ruta") && texts.contains("Sin internet"), texts.toString());
                assertTrue(texts.stream().anyMatch(text -> text.startsWith("Promedio 20.0 ms")), texts.toString());
                Button previous = (Button) pane.node().lookup("#history-previous"), next = (Button) pane.node().lookup("#history-next");
                assertFalse(previous.isDisabled(), "older data exists before this window");
                assertTrue(next.isDisabled(), "the latest window has nothing after it");
                previous.fire();
                assertEquals(from - HistoryPane.WINDOW_MS, loads.getLast()[0]);
                assertEquals(from, loads.getLast()[1]);
                pane.show(new History.Span(from - HistoryPane.WINDOW_MS, to), new History(from - HistoryPane.WINDOW_MS, from, List.of(), List.of(), List.of()));
                assertFalse(next.isDisabled());
                int before = loads.size();
                pane.tick(System.currentTimeMillis() + 120_000);
                assertEquals(before, loads.size(), "an older window does not auto refresh");
                next.fire();
                pane.show(new History.Span(from - HistoryPane.WINDOW_MS, to), window);
                pane.tick(System.currentTimeMillis() + 120_000);
                assertEquals(before + 2, loads.size(), "following the latest window refreshes every minute while shown");
                ThemeTest.snapshot(pane.node(), "tools-history-1320");
                return null;
            });
        }

        @Test
        @DisplayName("La gráfica dibuja el promedio en su hora real y lee el minuto bajo el puntero")
        void chartDrawsOnARealTimeAxis() throws Exception {
            fx(() -> {
                long from = 1_764_000_000_000L - 1_764_000_000_000L % MINUTE_MS, to = from + HistoryPane.WINDOW_MS;
                HistoryChart chart = new HistoryChart();
                AtomicReference<String> hover = new AtomicReference<>();
                chart.hover(hover::set);
                List<History.Bucket> buckets = new ArrayList<>();
                for (int i = 0; i < 120; i++) buckets.add(new History.Bucket(from + 300 * MINUTE_MS + i * MINUTE_MS, 12, 0, 10, 20, 40));
                chart.data(new History(from, to, buckets, List.of(), List.of()));
                StackPane root = new StackPane(chart);
                ThemeTest.scene(root, 600, 220);
                // EJE DE 50 px A LA IZQUIERDA Y 10 A LA DERECHA, ESCALA DE 60 ms Y AREA DE 18 A 198 px
                double x = 50 + (300 + 60 + 0.5) * MINUTE_MS / (double) HistoryPane.WINDOW_MS * 540, y = 18 + 180 - 20 / 60.0 * 180;
                SnapshotParameters black = new SnapshotParameters();
                black.setFill(Color.BLACK);
                WritableImage shot = chart.snapshot(black, null);
                boolean line = false;
                for (int dy = -3; dy <= 3 && !line; dy++) {
                    Color pixel = shot.getPixelReader().getColor((int) Math.round(x), (int) Math.round(y) + dy);
                    line = pixel.getBlue() > 0.7 && pixel.getRed() > 0.6;
                }
                assertTrue(line, "the average line sits at 20 ms on its minute");
                Color empty = shot.getPixelReader().getColor((int) Math.round(50 + 30 * MINUTE_MS / (double) HistoryPane.WINDOW_MS * 540), (int) Math.round(y));
                assertFalse(empty.getBlue() > 0.7 && empty.getRed() > 0.6, "minutes without data stay empty");
                chart.fireEvent(new MouseEvent(MouseEvent.MOUSE_MOVED, x, y, x, y, MouseButton.NONE, 0, false, false, false, false,
                        false, false, false, false, false, false, null));
                assertNotNull(hover.get());
                assertTrue(hover.get().contains("20.0 ms") && hover.get().contains("pérdida 0 %"), hover.get());
                chart.fireEvent(new MouseEvent(MouseEvent.MOUSE_EXITED, x, y, x, y, MouseButton.NONE, 0, false, false, false, false,
                        false, false, false, false, false, false, null));
                assertNull(hover.get());
                Bounds bounds = chart.getLayoutBounds();
                assertEquals(600, bounds.getWidth(), 0.5);
                return null;
            });
        }
    }

    @Test
    @DisplayName("Dispositivos y Herramientas caben sin desbordar a 1320 y 560 px")
    void devicesAndToolsFitWideAndNarrowWindows() throws Exception {
        for (int width: new int[]{1320, 560}) fx(() -> {
            DashboardScreen dashboard = new DashboardScreen();
            try {
                populate(dashboard);
                dashboard.devices().actions(new DeviceTable.Actions() {
                    @Override public void portal(String connection, Device device, String url) {}
                    @Override public void ping(String connection, Device device, Ip address) {}
                    @Override public void wake(String connection, Device device) {}
                    @Override public void scan(String connection, Device device) {}
                });
                StackPane root = new StackPane(dashboard.node());
                ThemeTest.scene(root, width, 900);
                for (View view: List.of(View.NETWORK, View.TOOLS)) {
                    dashboard.view(view);
                    root.applyCss();
                    root.layout();
                    ScrollPane page = (ScrollPane) root.lookup(view == View.NETWORK ? "#networkView" : "#toolsView");
                    double viewport = page.getViewportBounds().getWidth();
                    Bounds content = page.getContent().localToScene(page.getContent().getLayoutBounds());
                    List<Node> checked = view == View.NETWORK ? List.of(dashboard.devices().node()) : List.copyOf(page.getContent().lookupAll(".nx-card"));
                    for (Node card: checked) {
                        Bounds bounds = card.localToScene(card.getLayoutBounds());
                        assertTrue(bounds.getMaxX() <= content.getMinX() + viewport + 0.5, view + " overflows at " + width + ": " + bounds);
                    }
                    for (Node control: dashboard.devices().rows().lookupAll("#device-more")) if (view == View.NETWORK) {
                        Bounds bounds = control.localToScene(control.getBoundsInLocal());
                        assertTrue(bounds.getMaxX() <= content.getMinX() + viewport + 0.5, "row actions overflow at " + width);
                    }
                    ThemeTest.snapshot(view == View.NETWORK ? dashboard.devices().node() : page.getContent(),
                            (view == View.NETWORK ? "devices-card-" : "tools-view-") + width);
                }
            } finally {
                dashboard.close();
            }
            return null;
        });
    }

    // UTILITY

    // RED DE MUESTRA CON ROUTER Y SU IP PUBLICA, IMPRESORA CON TIPO ELEGIDO, MOVILES, IPV6, UN EQUIPO SIN RESPUESTA, HISTORIAL E INFORME
    private static void populate(DashboardScreen dashboard) {
        Ip gateway = Ip.parse("192.168.1.1");
        Wan.Connection connection = new Wan.Connection("Ethernet", "fixture", 7, Ip.parse("192.168.1.20"), gateway);
        List<Wan> wans = List.of(new Wan(connection, gateway, "lan:7:192.168.1.0/24", Ip.parse("187.190.42.117"), 2, 2, 2));
        ServiceInfo printer = new ServiceInfo("Oficina", "NPI1A2B3C.local", "HP LaserJet M404dn", "HP", true, List.of("http://192.168.1.90/"), "IPP+mDNS");
        HostEvidence share = HostEvidence.NONE.withMobile(false, false, false, true, false, HostEvidence.Form.PHONE, "Pixel 9", "Pixel de Ana");
        List<Device> devices = List.of(
                new Device("", gateway, Mac.parse("50:C7:BF:1A:22:01"), true, null, null, List.of(), "Router", DeviceKind.ROUTER, "", "TP-Link",
                        HostEvidence.NONE, Device.Presence.OBSERVED, 0, 0),
                new Device("", Ip.parse("192.168.1.20"), Mac.parse("A8:A1:59:3C:9E:10"), false, Ip.parse("2806:2f0:9000:1::20"), Ip.parse("fe80::a8a1:59ff:fe3c:9e10"),
                        List.of(), "", DeviceKind.DESKTOP, "DESKTOP-J-RAP", "ASRock", HostEvidence.NONE, Device.Presence.OBSERVED, 0, 0),
                new Device("", Ip.parse("192.168.1.40"), Mac.parse("00:11:32:AA:5F:C3"), false, null, null, List.of(), "", DeviceKind.NAS, "DS220",
                        "Synology", HostEvidence.NONE, Device.Presence.OBSERVED, 0, 0),
                new Device("", Ip.parse("192.168.1.61"), Mac.parse("F4:7B:09:6D:01:AE"), false, null, null, List.of(), "", DeviceKind.TV, "QN90",
                        "Samsung", HostEvidence.NONE, Device.Presence.UNRESPONSIVE, 0, 0),
                new Device("", Ip.parse("192.168.1.73"), Mac.parse("DA:A1:19:20:4B:77"), false, null, null, List.of(), "", DeviceKind.ANDROID, "Pixel-9.local",
                        "Google", share, Device.Presence.OBSERVED, 0, 0),
                new Device("", Ip.parse("192.168.1.90"), Mac.parse("3C:52:82:11:0E:5D"), false, null, null, List.of(), "", DeviceKind.PRINTER,
                        "NPI1A2B3C.local", "HP", HostEvidence.NONE.withServices(printer).withChosen(), Device.Presence.PENDING, 0, 0));
        Segment lan = new Segment("lan:7:192.168.1.0/24", "", Prefix.parse("192.168.1.0/24"), "Router", Segment.Kind.PRIMARY_DHCP,
                Segment.Layout.CHAIN, 0, devices, wans, "", "192.168.1.0/24");
        dashboard.applyNetwork(new Computer(1, 1, List.of(new Computer.Link(NIC, List.of(lan), List.of()))));
        long to = (System.currentTimeMillis() / MINUTE_MS + 1) * MINUTE_MS;
        List<History.Bucket> buckets = new ArrayList<>();
        for (int i = 0; i < 600; i++) {
            double base = 18 + 6 * Math.sin(i / 25.0) + (i % 97 == 0 ? 90 : 0);
            buckets.add(i >= 300 && i < 304 ? new History.Bucket(to - (600 - i) * MINUTE_MS, 12, 12, -1, -1, -1)
                    : new History.Bucket(to - (600 - i) * MINUTE_MS, 12, i % 53 == 0 ? 1 : 0, base - 6, base, base + 14));
        }
        List<History.Event> events = List.of(
                new History.Event(to - 503 * MINUTE_MS, History.Kind.LATENCY_SPIKE, State.AMBER, "Pico de latencia: 108 ms frente a 18 ms de mediana"),
                new History.Event(to - 300 * MINUTE_MS, History.Kind.INTERNET_LOST, State.BAD, "Sin respuesta de 8.8.8.8"),
                new History.Event(to - 296 * MINUTE_MS, History.Kind.INTERNET_RESTORED, State.GOOD, "Internet restablecido tras 4 min"),
                new History.Event(to - 120 * MINUTE_MS, History.Kind.ROUTE_CHANGED, State.NEUTRAL, "La ruta a 8.8.8.8 cambió en el salto 4"));
        dashboard.tools().history().show(new History.Span(to - 3 * HistoryPane.WINDOW_MS, to),
                new History(to - HistoryPane.WINDOW_MS, to, buckets, events, List.of()));
        dashboard.tools().netfix().result(new NetfixResult(List.of(new NetfixResult.Step("Caché DNS", true, 0, "Caché del resolvedor DNS vaciada."),
                new NetfixResult.Step("Catálogo de Winsock", true, 0, "Catálogo de Winsock restablecido: reinicia el equipo para aplicarlo.")), true));
        dashboard.tools().printer().report(new PrinterReport(Ip.parse("192.168.1.90"), 1, "HP", "HP LaserJet M404dn", "Oficina", "002.2307A",
                "VNB3K12345", State.GOOD, "Lista", List.of(), List.of(new PrinterReport.Supply("Tóner negro", 64), new PrinterReport.Supply("Tambor", 8)),
                List.of(new PrinterReport.Probe("IPP", 631, State.AMBER, "Responde sin cifrar"), new PrinterReport.Probe("IPPS", 443, State.GOOD, "TLS 1.2"),
                        new PrinterReport.Probe("Telnet", 23, State.BAD, "Puerto abierto"),
                        new PrinterReport.Probe("NetBIOS/WINS", 137, State.AMBER, "Responde su nombre NetBIOS")),
                List.of(new PrinterReport.Advice(State.BAD, "Desactiva Telnet desde el servidor web incorporado.",
                                "https://www.hp.com/us-en/shop/tech-takes/how-to-secure-home-printer-from-hackers"),
                        new PrinterReport.Advice(State.AMBER, "Desactiva NetBIOS/WINS si la red no lo usa.", ""),
                        new PrinterReport.Advice(State.GOOD, "Imprime sin controlador con IPP Everywhere.", "https://www.pwg.org/ipp/everywhere.html"))));
    }

    private static Device device(String ip, DeviceKind kind, String hostname, HostEvidence evidence) {
        return new Device("", Ip.parse(ip), null, false, null, null, List.of(), "", kind, hostname, "", evidence, Device.Presence.OBSERVED, 0, 0);
    }

    // DOS HORAS DE MINUTOS A 20 ms CON UN PICO, UN CAMBIO DE RUTA Y UNA CAIDA
    private static History history(long from, long to) {
        List<History.Bucket> buckets = new ArrayList<>();
        for (int i = 0; i < 120; i++) buckets.add(new History.Bucket(to - (120 - i) * MINUTE_MS, 12, 0, 12, 20, 30));
        List<History.Event> events = List.of(
                new History.Event(to - 100 * MINUTE_MS, History.Kind.LATENCY_SPIKE, State.AMBER, "Pico de latencia: 180 ms"),
                new History.Event(to - 60 * MINUTE_MS, History.Kind.ROUTE_CHANGED, State.NEUTRAL, "La ruta a 8.8.8.8 cambió en el salto 3"),
                new History.Event(to - 20 * MINUTE_MS, History.Kind.INTERNET_LOST, State.BAD, "Sin internet durante 2 min"));
        return new History(from, to, buckets, events, List.of());
    }

    private static List<String> texts(Node root) {
        return root.lookupAll(".label").stream().filter(Label.class::isInstance).map(Label.class::cast).map(Label::getText)
                .filter(text -> text != null && !text.isEmpty()).toList();
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(30, TimeUnit.SECONDS);
    }
}
