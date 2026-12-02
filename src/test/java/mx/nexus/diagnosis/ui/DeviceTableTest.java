package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.ui.components.DeviceTable;
import mx.nexus.diagnosis.ui.components.KindPicker;
import java.awt.Font;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javafx.application.Platform;
import javafx.event.EventType;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseButton;
import javafx.scene.input.MouseEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica la tabla de dispositivos: nombres y direcciones por fila, columnas por ancho, orden manual y selector de tipo. */
@DisplayName("Tabla de dispositivos")
public class DeviceTableTest {
    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Nested
    @DisplayName("Contenido de la fila")
    class Content {
        @Test
        @DisplayName("Nombra impresoras por su anuncio, móviles por su nombre y el resto por fabricante, host o IP")
        void namesFollowTheAnnouncementThenVendorHostOrIp() throws Exception {
            fx(() -> {
                DeviceTable table = new DeviceTable(null);
                List<String> heads = table.node().lookupAll(".nx-table-head").stream().map(Label.class::cast).map(Label::getText)
                        .filter(text -> !text.isEmpty()).toList();
                assertEquals(List.of("DISPOSITIVO", "DIRECCIONES", "HOST", "ESTADO"), heads);
                ServiceInfo announced = new ServiceInfo("ImpresoraAbyy", "NPI123.local", "HP LaserJet Professional P1102w", "HP", true, List.of(), "IPP+mDNS");
                HBox printer = row(device("192.168.0.67", DeviceKind.PRINTER, "NPI123.local", "HP", HostEvidence.NONE.withServices(announced)));
                assertEquals("ImpresoraAbyy", title(printer));
                assertEquals("Impresora · HP LaserJet Professional P1102w", subtitle(printer), "the model follows the kind under a different name");
                ServiceInfo unnamed = new ServiceInfo("", "", "LaserJet M110w", "HP", true, List.of(), "IPP");
                HBox model = row(device("192.168.0.68", DeviceKind.PRINTER, "", "HP", HostEvidence.NONE.withServices(unnamed)));
                assertEquals("LaserJet M110w", title(model));
                assertEquals("Impresora", subtitle(model), "a model shown as the name is not repeated");
                assertEquals("Huawei", title(row(device("192.168.0.9", DeviceKind.GENERIC, "laptop.local", "Huawei", HostEvidence.NONE))));
                assertEquals("laptop.local", title(row(device("192.168.0.9", DeviceKind.GENERIC, "laptop.local", "", HostEvidence.NONE))));
                assertEquals("192.168.0.9", title(row(device("192.168.0.9", DeviceKind.GENERIC, "", "", HostEvidence.NONE))));
                HostEvidence share = HostEvidence.NONE.withMobile(false, false, false, true, false, HostEvidence.Form.PHONE, "Pixel 8", "Pixel de Ana");
                HBox phone = row(device("192.168.0.12", DeviceKind.ANDROID, "Pixel-8.local", "Google", share));
                assertEquals("Pixel de Ana", title(phone));
                assertEquals("Android · Pixel 8", subtitle(phone));
                assertTrue(detail(phone).contains("Android probable por Quick Share (mDNS) · Pixel 8"), "the evidence line unfolds under the name");
                HostEvidence continuity = HostEvidence.NONE.withMobile(false, false, false, false, true, HostEvidence.Form.UNKNOWN, "", "");
                HBox iphone = row(device("192.168.0.13", null, "iPhone-de-Juan.local", "", continuity));
                assertEquals("iPhone-de-Juan.local", title(iphone), "without an announced name or model the hostname names the phone");
                assertTrue(subtitle(iphone).startsWith("iPhone"), "a row without inventory type classifies with its evidence");
                HBox routed = row(device("192.168.0.3", DeviceKind.GENERIC, "pve.not48", "Proxmox Virtual Environment",
                        HostEvidence.NONE.withServices(new ServiceInfo("pve.not48", "pve.not48", "", "Proxmox Virtual Environment", false, List.of(), "TLS"))));
                assertEquals("Proxmox Virtual Environment", title(routed), "a routed device keeps the vendor its certificate declares");
                assertFalse(texts(routed).contains("Nombre interno"), "the internal name is not the visible device name");
                return null;
            });
        }

        @Test
        @DisplayName("Las direcciones apilan IP, IP pública validada y MAC; las IPv6 viajan en su etiqueta")
        void addressesStackTheIpThePublicIpAndTheMac() throws Exception {
            fx(() -> {
                Device router = device("192.168.1.1", DeviceKind.ROUTER, "", "TP-Link", HostEvidence.NONE);
                Wan.Connection connection = new Wan.Connection("Ethernet", "{nic}", 7, Ip.parse("192.168.1.20"), router.ip());
                DeviceTable table = new DeviceTable(null);
                table.show("lan", List.of(new DeviceTable.Entry(router, List.of(new Wan(connection, router.ip(), "lan:7:192.168.1.0/24",
                        Ip.parse("8.8.8.8"), 1, 1, 1)), null)));
                HBox gateway = (HBox) table.rows().getChildren().getFirst();
                assertEquals(List.of("192.168.1.1", "8.8.8.8", "Sin MAC"), texts(gateway.lookup(".nx-dev-address")));
                Label exit = (Label) gateway.lookup(".nx-dev-address").lookupAll(".label").stream().map(Label.class::cast)
                        .filter(label -> "8.8.8.8".equals(label.getText())).findFirst().orElseThrow();
                assertTrue(exit.getTooltip().getText().startsWith("IP pública validada por la ruta privada 192.168.1.1"));
                Device local = new Device("", Ip.parse("192.168.1.30"), Mac.parse("02:11:22:33:44:55"), false, Ip.parse("2806:2f0:71c0:f527::30"),
                        Ip.parse("fe80::1"), List.of(), "", DeviceKind.GENERIC, "", "", HostEvidence.NONE, Device.Presence.OBSERVED, 0, 0);
                HBox dual = row(local);
                assertEquals(List.of("192.168.1.30", "IPv6", "02:11:22:33:44:55"), texts(dual.lookup(".nx-dev-address")));
                Label tag = (Label) dual.lookup(".nx-dev-v6");
                assertTrue(tag.getTooltip().getText().contains("IPv6 pública: 2806:2f0:71c0:f527::30"));
                assertTrue(tag.getTooltip().getText().contains("IPv6 local: fe80::1"));
                Device v6only = new Device("", Ip.parse("2806:2f0:71c0:f527::5"), null, false, Ip.parse("2806:2f0:71c0:f527::5"), null, List.of(), "",
                        DeviceKind.GENERIC, "", "", HostEvidence.NONE, Device.Presence.OBSERVED, 0, 0);
                HBox only = row(v6only);
                assertEquals(List.of("2806:2f0:71c0:f527::5", "Sin MAC"), texts(only.lookup(".nx-dev-address")),
                        "an IPv6-only row shows its address once and never invents an IPv4");
                return null;
            });
        }

        @Test
        @DisplayName("El estado prioriza un conflicto de IP y el tipo elegido lleva su marca")
        void stateShowsConflictsAndChosenKindsCarryAMark() throws Exception {
            fx(() -> {
                Device phone = device("192.168.1.40", DeviceKind.PHONE, "phone.local", "Xiaomi", HostEvidence.NONE.withChosen());
                DeviceTable table = new DeviceTable(null);
                LanAnomalies.IpConflict conflict = new LanAnomalies.IpConflict(7, "Ethernet", phone.ip(),
                        List.of(Mac.parse("02:00:00:00:00:01"), Mac.parse("02:00:00:00:00:02")), LanAnomalies.Level.DANGER, "Dos MAC responden");
                table.show("lan:7:192.168.1.0/24", List.of(new DeviceTable.Entry(phone, List.of(), conflict)));
                HBox row = (HBox) table.rows().getChildren().getFirst();
                assertTrue(texts(row.lookup(".nx-dev-state")).contains("Conflicto IP"));
                assertTrue(row.lookup(".nx-dev-state").lookup(".nx-state-bad") != null, "a DANGER conflict paints the pill red");
                assertNotNull(((Label) row.lookup(".nx-dev-sub")).getGraphic(), "a kind chosen by the user carries the pin");
                table.show("lan:7:192.168.1.0/24", List.of(new DeviceTable.Entry(phone, List.of(), null)));
                assertTrue(texts(row.lookup(".nx-dev-state")).contains("Conectado"), "the same node refills in place");
                assertSame(row, table.rows().getChildren().getFirst());
                return null;
            });
        }

        @Test
        @DisplayName("El menú Más ofrece portal, Wake-on-LAN, puertos y tipo, y el ping va directo con una sola dirección")
        void moreMenuOffersTheSecondaryActions() throws Exception {
            fx(() -> {
                List<String> calls = new ArrayList<>();
                DeviceTable table = new DeviceTable(actions(calls));
                Device router = device("192.168.1.1", DeviceKind.ROUTER, "", "TP-Link", HostEvidence.NONE);
                table.show("lan", List.of(new DeviceTable.Entry(router, List.of(), null)));
                Node row = table.rows().getChildren().getFirst();
                List<String> ids = ((Button) row.lookup("#device-more")).getContextMenu().getItems().stream().map(MenuItem::getId).toList();
                assertEquals(List.of("device-portal", "device-wake", "device-scan", "device-type"), ids.stream().filter(id -> id != null).toList());
                item(row, "device-portal").fire();
                item(row, "device-wake").fire();
                item(row, "device-scan").fire();
                ((Button) row.lookup("#device-ping")).fire();
                assertEquals(List.of("portal http://192.168.1.1/", "wake 192.168.1.1", "scan 192.168.1.1", "ping 192.168.1.1"), calls);
                DeviceTable disabled = new DeviceTable(null);
                disabled.show("lan", List.of(new DeviceTable.Entry(router, List.of(), null)));
                assertTrue(disabled.rows().getChildren().getFirst().lookup("#device-ping").isDisabled());
                assertTrue(disabled.rows().getChildren().getFirst().lookup("#device-kind").isDisabled(), "without actions the kind is fixed too");
                return null;
            });
        }
    }

    @Nested
    @DisplayName("Disposición")
    class Layout {
        @Test
        @DisplayName("Las filas miden 48 px y el texto queda centrado")
        void rowsAreFortyEightPixelsTall() throws Exception {
            fx(() -> {
                DeviceTable table = new DeviceTable(null);
                table.show("lan", List.of(new DeviceTable.Entry(device("192.168.1.40", DeviceKind.GENERIC, "phone.local", "Xiaomi", HostEvidence.NONE), List.of(), null)));
                ThemeTest.scene(new StackPane(table.node()), 1320, 300);
                HBox row = (HBox) table.rows().getChildren().getFirst();
                assertEquals(48, row.getHeight(), 2.5, "prototype row height");
                Bounds address = row.lookup(".nx-dev-address").localToScene(row.lookup(".nx-dev-address").getBoundsInLocal());
                Bounds whole = row.localToScene(row.getBoundsInLocal());
                assertEquals(whole.getCenterY(), address.getCenterY(), 2);
                return null;
            });
        }

        @Test
        @DisplayName("Sin host bajo 860 px y con la píldora solo en glifo bajo 620 px, sin desbordar")
        void columnsCollapseWithTheTableWidth() throws Exception {
            for (int width: new int[]{1320, 760, 470}) fx(() -> {
                DeviceTable table = new DeviceTable(null);
                Device laptop = device("192.168.100.200", DeviceKind.LAPTOP, "laptop-de-ana.local", "Lenovo", HostEvidence.NONE);
                table.show("lan", List.of(new DeviceTable.Entry(laptop, List.of(), null)));
                ThemeTest.scene(new StackPane(table.node()), width, 300);
                HBox row = (HBox) table.rows().getChildren().getFirst();
                Node host = row.lookup(".nx-dev-host");
                Label state = (Label) row.lookup(".nx-dev-state").lookup(".nx-verdict-val");
                assertEquals(width >= 860, host.isVisible() && host.isManaged(), "host column at " + width);
                assertEquals(width >= 620, state.isVisible(), "pill text at " + width);
                assertEquals(width >= 860, subtitle(row).equals("Laptop"), "the hostname joins the second line when its column hides");
                Bounds controls = row.lookup("#device-more").localToScene(row.lookup("#device-more").getBoundsInLocal());
                assertTrue(controls.getMaxX() <= width + 0.5, "row overflows at " + width + ": " + controls);
                assertTrue(row.lookup(".nx-dev-title").getLayoutBounds().getWidth() > 60, "the device name keeps room at " + width);
                ThemeTest.snapshot(table.node(), "device-table-" + width);
                return null;
            });
        }
    }

    @Nested
    @DisplayName("Orden manual")
    class Order {
        @Test
        @DisplayName("El orden guardado va primero y los equipos nuevos después por IP")
        void savedOrderLeadsAndNewDevicesFollowByIp() throws Exception {
            fx(() -> {
                List<String> calls = new ArrayList<>();
                DeviceTable table = new DeviceTable(new Recorder(calls, List.of("ip:192.168.1.3@lan", "ip:192.168.1.1@lan")));
                table.show("lan", entries("192.168.1.4", "192.168.1.1", "192.168.1.2", "192.168.1.3"));
                assertEquals(List.of("192.168.1.3", "192.168.1.1", "192.168.1.2", "192.168.1.4"), order(table));
                return null;
            });
        }

        @Test
        @DisplayName("Alt+flecha mueve la fila enfocada y entrega el orden nuevo")
        void altArrowMovesTheFocusedRow() throws Exception {
            fx(() -> {
                List<String> calls = new ArrayList<>();
                DeviceTable table = new DeviceTable(actions(calls));
                table.show("lan", entries("192.168.1.1", "192.168.1.2", "192.168.1.3"));
                ThemeTest.scene(new StackPane(table.node()), 1320, 400);
                Node first = table.rows().getChildren().getFirst();
                first.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.DOWN, false, false, true, false));
                assertEquals(List.of("192.168.1.2", "192.168.1.1", "192.168.1.3"), order(table));
                assertEquals("order lan ip:192.168.1.2@lan,ip:192.168.1.1@lan,ip:192.168.1.3@lan", calls.getLast());
                table.show("lan", entries("192.168.1.1", "192.168.1.2", "192.168.1.3"));
                assertEquals(List.of("192.168.1.2", "192.168.1.1", "192.168.1.3"), order(table), "the session keeps the manual order");
                return null;
            });
        }

        @Test
        @DisplayName("Arrastrar por el asa mueve la fila al soltar, Esc lo cancela y las actualizaciones esperan")
        void dragByTheGripReordersOnRelease() throws Exception {
            fx(() -> {
                List<String> calls = new ArrayList<>();
                DeviceTable table = new DeviceTable(actions(calls));
                table.show("lan", entries("192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4"));
                StackPane root = new StackPane(table.node());
                ThemeTest.scene(root, 1320, 500);
                HBox first = (HBox) table.rows().getChildren().getFirst();
                double height = first.getHeight();
                Node grip = first.lookup(".nx-dev-grip");
                Bounds bounds = grip.localToScene(grip.getBoundsInLocal());
                double x = bounds.getCenterX(), y = bounds.getCenterY();
                grip.fireEvent(mouse(MouseEvent.MOUSE_PRESSED, x, y));
                grip.fireEvent(mouse(MouseEvent.MOUSE_DRAGGED, x, y + 2));
                assertTrue(table.node().lookup(".nx-dev-ghost") == null, "the dead zone does not start a drag");
                grip.fireEvent(mouse(MouseEvent.MOUSE_DRAGGED, x, y + 20));
                assertNotNull(table.node().lookup(".nx-dev-ghost"), "a real drag floats a ghost");
                assertTrue(first.getStyleClass().contains("nx-dev-slot"), "the source row becomes the drop slot");
                // UNA FOTO NUEVA DURANTE EL ARRASTRE ESPERA A QUE TERMINE
                table.show("lan", entries("192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5"));
                assertEquals(4, table.rows().getChildren().size());
                grip.fireEvent(mouse(MouseEvent.MOUSE_DRAGGED, x, y + height * 2 + 12));
                grip.fireEvent(mouse(MouseEvent.MOUSE_RELEASED, x, y + height * 2 + 12));
                assertNull(table.node().lookup(".nx-dev-ghost"));
                assertFalse(first.getStyleClass().contains("nx-dev-slot"));
                assertEquals(List.of("192.168.1.2", "192.168.1.3", "192.168.1.1", "192.168.1.4", "192.168.1.5"), order(table),
                        "the row lands after the rows whose middle it passed and the queued update follows");
                assertEquals("order lan ip:192.168.1.2@lan,ip:192.168.1.3@lan,ip:192.168.1.1@lan,ip:192.168.1.4@lan", calls.getLast());
                // ESC DEVUELVE LA FILA A SU LUGAR SIN GUARDAR
                int saved = calls.size();
                Node again = table.rows().getChildren().getFirst().lookup(".nx-dev-grip");
                Bounds start = again.localToScene(again.getBoundsInLocal());
                again.fireEvent(mouse(MouseEvent.MOUSE_PRESSED, start.getCenterX(), start.getCenterY()));
                again.fireEvent(mouse(MouseEvent.MOUSE_DRAGGED, start.getCenterX(), start.getCenterY() + height * 3));
                root.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.ESCAPE, false, false, false, false));
                again.fireEvent(mouse(MouseEvent.MOUSE_RELEASED, start.getCenterX(), start.getCenterY() + height * 3));
                assertEquals(List.of("192.168.1.2", "192.168.1.3", "192.168.1.1", "192.168.1.4", "192.168.1.5"), order(table));
                assertEquals(saved, calls.size(), "a cancelled drag saves nothing");
                assertTrue(table.rows().getChildren().stream().allMatch(row -> row.getTranslateY() == 0));
                return null;
            });
        }
    }

    @Test
    @DisplayName("El hueco se mueve en vivo: la fila superada sube y el origen queda como hueco debajo")
    void liveGapShiftsRowsWhileDragging() throws Exception {
        AtomicReference<DeviceTable> holder = new AtomicReference<>();
        AtomicReference<StackPane> scene = new AtomicReference<>();
        double[] point = new double[3];
        fx(() -> {
            DeviceTable table = new DeviceTable(actions(new ArrayList<>()));
            table.show("lan", entries("192.168.1.1", "192.168.1.2", "192.168.1.3"));
            StackPane root = new StackPane(table.node());
            root.getStyleClass().add("nx-app-bg");
            ThemeTest.scene(root, 1320, 260);
            Node grip = table.rows().getChildren().getFirst().lookup(".nx-dev-grip");
            Bounds bounds = grip.localToScene(grip.getBoundsInLocal());
            point[0] = bounds.getCenterX();
            point[1] = bounds.getCenterY();
            point[2] = ((HBox) table.rows().getChildren().getFirst()).getHeight();
            grip.fireEvent(mouse(MouseEvent.MOUSE_PRESSED, point[0], point[1]));
            grip.fireEvent(mouse(MouseEvent.MOUSE_DRAGGED, point[0], point[1] + 10));
            grip.fireEvent(mouse(MouseEvent.MOUSE_DRAGGED, point[0], point[1] + point[2] + 8));
            holder.set(table);
            scene.set(root);
            return null;
        });
        // LAS TRASLACIONES DE 110 ms CORREN CON LOS PULSOS DE JAVAFX
        Thread.sleep(400);
        fx(() -> {
            DeviceTable table = holder.get();
            Node source = table.rows().getChildren().getFirst(), passed = table.rows().getChildren().get(1);
            double step = point[2] + table.rows().getSpacing();
            assertEquals(step, source.getTranslateY(), 1, "the slot moved one row down");
            assertEquals(-step, passed.getTranslateY(), 1, "the passed row moved up into the old slot");
            assertEquals(0, table.rows().getChildren().get(2).getTranslateY(), 0.1);
            ThemeTest.snapshot(scene.get().getScene(), "device-table-drag");
            Node grip = source.lookup(".nx-dev-grip");
            grip.fireEvent(mouse(MouseEvent.MOUSE_RELEASED, point[0], point[1] + point[2] + 8));
            assertEquals(List.of("192.168.1.2", "192.168.1.1", "192.168.1.3"), order(table));
            return null;
        });
    }

    @Nested
    @DisplayName("Selector de tipo")
    class Picker {
        @Test
        @DisplayName("Lista cada tipo con Automático, marca el vigente y entrega la elección")
        void listsEveryKindAndReportsTheChoice() throws Exception {
            fx(() -> {
                AtomicReference<DeviceKind> chosen = new AtomicReference<>(DeviceKind.GENERIC);
                VBox panel = KindPicker.panel(DeviceKind.PRINTER, true, chosen::set);
                ThemeTest.scene(new StackPane(panel), 360, 460);
                ThemeTest.snapshot(panel, "kind-picker");
                List<Button> options = panel.lookupAll(".nx-kind-option").stream().map(Button.class::cast).toList();
                assertEquals(DeviceKind.values().length + 1, options.size());
                assertEquals("Automático", options.getFirst().getText());
                assertTrue(panel.lookup("#kind-printer").getPseudoClassStates().stream().anyMatch(state -> state.getPseudoClassName().equals("current")));
                ((Button) panel.lookup("#kind-access-point")).fire();
                assertEquals(DeviceKind.ACCESS_POINT, chosen.get());
                ((Button) panel.lookup("#kind-auto")).fire();
                assertNull(chosen.get(), "automatic clears the user's choice");
                VBox automatic = KindPicker.panel(DeviceKind.LAPTOP, false, kind -> {});
                assertTrue(automatic.lookup("#kind-auto").getPseudoClassStates().stream().anyMatch(state -> state.getPseudoClassName().equals("current")));
                return null;
            });
        }

        @Test
        @DisplayName("Los glifos propios existen en la fuente empaquetada")
        void ownGlyphsExistInTheBundledFont() throws Exception {
            try (InputStream stream = DeviceTableTest.class.getResourceAsStream("/fonts/fa-solid-900.ttf")) {
                Font solid = Font.createFont(Font.TRUETYPE_FONT, stream);
                // ASA, CHINCHETA, AUTOMATICO, HISTORIAL Y FLECHAS DE NAVEGACION
                for (final char glyph: new char[]{'', '', '', '', '', ''})
                    assertTrue(solid.canDisplay(glyph), Integer.toHexString(glyph));
            }
        }
    }

    // UTILITY

    private static Device device(String ip, DeviceKind kind, String hostname, String vendor, HostEvidence evidence) {
        return new Device("", Ip.parse(ip), null, kind == DeviceKind.ROUTER, null, null, List.of(), "Nombre interno", kind, hostname,
                vendor, evidence, Device.Presence.OBSERVED, 0, 0);
    }

    private static List<DeviceTable.Entry> entries(String... ips) {
        List<DeviceTable.Entry> out = new ArrayList<>();
        for (final String ip: ips) out.add(new DeviceTable.Entry(device(ip, DeviceKind.GENERIC, "", "", HostEvidence.NONE), List.of(), null));
        return out;
    }

    private static HBox row(Device device) {
        DeviceTable table = new DeviceTable(null);
        table.show("lan", List.of(new DeviceTable.Entry(device, List.of(), null)));
        return (HBox) table.rows().getChildren().getFirst();
    }

    private static List<String> order(DeviceTable table) {
        return table.rows().getChildren().stream().map(row -> ((Label) row.lookup(".nx-dev-title")).getText()).toList();
    }

    private static String title(Node row) {
        return ((Label) row.lookup(".nx-dev-title")).getText();
    }

    private static String subtitle(Node row) {
        return ((Label) row.lookup(".nx-dev-sub")).getText();
    }

    private static String detail(Node row) {
        return ((Label) row.lookup(".nx-dev-detail")).getText();
    }

    private static List<String> texts(Node root) {
        return root.lookupAll(".label").stream().map(Label.class::cast).map(Label::getText).filter(text -> text != null && !text.isEmpty()).toList();
    }

    private static MenuItem item(Node row, String id) {
        return ((Button) row.lookup("#device-more")).getContextMenu().getItems().stream().filter(entry -> id.equals(entry.getId())).findFirst().orElseThrow();
    }

    private static MouseEvent mouse(EventType<MouseEvent> type, double x, double y) {
        return new MouseEvent(type, x, y, x, y, MouseButton.PRIMARY, 1, false, false, false, false, true, false, false, false, false, false, null);
    }

    private static DeviceTable.Actions actions(List<String> calls) {
        return new Recorder(calls, List.of());
    }

    // ACCIONES QUE ANOTAN CADA LLAMADA Y DEVUELVEN UN ORDEN GUARDADO FIJO
    private record Recorder(List<String> calls, List<String> saved) implements DeviceTable.Actions {
        @Override public void portal(String connection, Device device, String url) { this.calls.add("portal " + url); }
        @Override public void ping(String connection, Device device, Ip address) { this.calls.add("ping " + address.text()); }
        @Override public void wake(String connection, Device device) { this.calls.add("wake " + device.ip().text()); }
        @Override public void scan(String connection, Device device) { this.calls.add("scan " + device.ip().text()); }
        @Override public List<String> order(String connection) { return this.saved; }
        @Override public void order(String connection, List<String> keys) { this.calls.add("order " + connection + " " + String.join(",", keys)); }
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(30, TimeUnit.SECONDS);
    }
}
