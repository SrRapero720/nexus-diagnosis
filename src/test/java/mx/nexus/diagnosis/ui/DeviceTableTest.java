package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.Wan;
import mx.nexus.diagnosis.ui.components.DeviceTable;
import javafx.application.Platform;
import javafx.geometry.Bounds;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

// FILA COMPARTIDA DE DISPOSITIVOS: NOMBRE VISIBLE, COLUMNAS Y CELDAS DE IP CENTRADAS.
class DeviceTableTest {
    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Test
    void theDeviceColumnNamesPrintersByTheirAnnouncementAndTheRestByVendorHostOrIp() throws Exception {
        runFx(() -> {
            // EL CUERPO DE LA TABLA (ENCABEZADO Y FILAS) VIVE DENTRO DE SU DESPLAZAMIENTO HORIZONTAL
            List<String> heads = DeviceTable.table().rows().getParent().lookupAll(".nx-table-head").stream().map(Label.class::cast).map(Label::getText).toList();
            assertEquals(List.of("", "Dispositivo", "Host", "IPv4", "IPv6 (pública / local)", "MAC", "Estado", "Acciones"), heads);
            ServiceInfo announced = new ServiceInfo("ImpresoraAbyy", "NPI123.local", "HP LaserJet Professional P1102w", "HP", true, List.of(), "IPP+mDNS");
            VBox printer = cell(DeviceTable.row(device("192.168.0.67", DeviceKind.PRINTER, "NPI123.local", "HP",
                    HostEvidence.NONE.withServices(announced)), List.of(), "lan", null), 1);
            assertEquals("ImpresoraAbyy", text(printer, 0));
            assertEquals("HP LaserJet Professional P1102w", text(printer, 2), "the model stays below a different shown name");
            ServiceInfo unnamed = new ServiceInfo("", "", "LaserJet M110w", "HP", true, List.of(), "IPP");
            VBox model = cell(DeviceTable.row(device("192.168.0.68", DeviceKind.PRINTER, "", "HP",
                    HostEvidence.NONE.withServices(unnamed)), List.of(), "lan", null), 1);
            assertEquals("LaserJet M110w", text(model, 0));
            assertEquals(1, texts(model).stream().filter("LaserJet M110w"::equals).count(), "a model shown as the name is not repeated");
            assertEquals("Huawei", text(cell(DeviceTable.row(device("192.168.0.9", DeviceKind.GENERIC, "laptop.local", "Huawei",
                    HostEvidence.NONE), List.of(), "lan", null), 1), 0));
            assertEquals("laptop.local", text(cell(DeviceTable.row(device("192.168.0.9", DeviceKind.GENERIC, "laptop.local", "",
                    HostEvidence.NONE), List.of(), "lan", null), 1), 0));
            assertEquals("192.168.0.9", text(cell(DeviceTable.row(device("192.168.0.9", DeviceKind.GENERIC, "", "",
                    HostEvidence.NONE), List.of(), "lan", null), 1), 0));
            // UN MOVIL SE NOMBRA POR EL NOMBRE QUE EL MISMO ANUNCIA, LUEGO SU MODELO Y DEBAJO EL TIPO Y LA EVIDENCIA
            HostEvidence share = HostEvidence.NONE.withMobile(false, false, false, true, false, HostEvidence.Form.PHONE, "Pixel 8", "Pixel de Ana");
            VBox phone = cell(DeviceTable.row(device("192.168.0.12", DeviceKind.ANDROID, "Pixel-8.local", "Google",
                    share), List.of(), "lan", null), 1);
            assertEquals(List.of("Pixel de Ana", "Android", "Pixel 8", "Android probable por Quick Share (mDNS) · Pixel 8"), texts(phone));
            HostEvidence continuity = HostEvidence.NONE.withMobile(false, false, false, false, true, HostEvidence.Form.UNKNOWN, "", "");
            VBox iphone = cell(DeviceTable.row(device("192.168.0.13", null, "iPhone-de-Juan.local", "", continuity), List.of(), "lan", null), 1);
            assertEquals("iPhone-de-Juan.local", text(iphone, 0), "without an announced name or model the hostname names the phone");
            assertEquals("iPhone / iPad", text(iphone, 1), "a row without inventory type classifies with its evidence");
            VBox routed = cell(DeviceTable.row(device("192.168.0.3", DeviceKind.GENERIC, "pve.not48", "Proxmox Virtual Environment",
                    HostEvidence.NONE.withServices(new ServiceInfo("pve.not48", "pve.not48", "", "Proxmox Virtual Environment", false, List.of(), "TLS"))),
                    List.of(), "vpn", null), 1);
            assertEquals("Proxmox Virtual Environment", text(routed, 0), "a routed device keeps the vendor its certificate declares");
            return null;
        });
    }

    @Test
    void ipCellsListOnlyTheLinesThatExistAndStayVerticallyCentred() throws Exception {
        runFx(() -> {
            Device router = device("192.168.1.1", DeviceKind.ROUTER, "", "TP-Link", HostEvidence.NONE);
            Wan.Connection connection = new Wan.Connection("Ethernet", "{nic}", 7, Ip.parse("192.168.1.20"), router.ip());
            HBox row = DeviceTable.row(router, List.of(new Wan(connection, router.ip(), "lan:7:192.168.1.0/24", Ip.parse("8.8.8.8"), 1, 1, 1)),
                    "lan", null);
            VBox ipv4 = cell(row, 3), ipv6 = cell(row, 4);
            assertEquals(List.of("192.168.1.1", "8.8.8.8"), texts(ipv4));
            assertTrue(((Label) ipv4.getChildren().getLast()).getTooltip().getText().startsWith("IP pública validada por la ruta privada 192.168.1.1"));
            assertEquals(List.of("—"), texts(ipv6), "a row without IPv6 shows a single dash");
            assertEquals(Pos.CENTER_LEFT, ipv4.getAlignment());
            assertEquals(Pos.CENTER_LEFT, ipv6.getAlignment());
            Device local = new Device("", Ip.parse("192.168.1.30"), null, false, null, Ip.parse("fe80::1"), List.of(), "", DeviceKind.GENERIC,
                    "", "", HostEvidence.NONE, Device.Presence.OBSERVED, 0, 0);
            assertEquals(List.of("fe80::1"), texts(cell(DeviceTable.row(local, List.of(), "lan", null), 4)));
            Device v6only = new Device("", Ip.parse("2806:2f0:71c0:f527::5"), null, false, Ip.parse("2806:2f0:71c0:f527::5"), null, List.of(), "",
                    DeviceKind.GENERIC, "", "", HostEvidence.NONE, Device.Presence.OBSERVED, 0, 0);
            HBox only = DeviceTable.row(v6only, List.of(), "lan", null);
            assertEquals(List.of("—"), texts(cell(only, 3)), "only IPv6-only rows show a dash in the IPv4 cell");
            assertEquals(List.of("2806:2f0:71c0:f527::5"), texts(cell(only, 4)));
            // UNA SOLA LINEA DE IPV4 QUEDA A MEDIA ALTURA DE LA FILA, IGUAL QUE LAS CELDAS DE UNA LINEA
            HBox plain = DeviceTable.row(device("192.168.1.40", DeviceKind.GENERIC, "phone.local", "Xiaomi", HostEvidence.NONE), List.of(), "lan", null);
            ThemeTest.scene(new StackPane(new VBox(plain)), 1320, 200);
            Bounds line = cell(plain, 3).getChildren().getFirst().localToScene(cell(plain, 3).getChildren().getFirst().getBoundsInLocal());
            Bounds whole = plain.localToScene(plain.getBoundsInLocal());
            assertTrue(cell(plain, 1).getHeight() > line.getHeight() * 1.5, "the device cell sets a taller row");
            assertEquals(whole.getCenterY(), line.getCenterY(), 1.5);
            assertFalse(texts(cell(plain, 1)).contains("Nombre interno"), "the internal name is not the visible device name");
            return null;
        });
    }

    private static Device device(String ip, DeviceKind kind, String hostname, String vendor, HostEvidence evidence) {
        return new Device("", Ip.parse(ip), null, kind == DeviceKind.ROUTER, null, null, List.of(), "Nombre interno", kind, hostname,
                vendor, evidence, Device.Presence.OBSERVED, 0, 0);
    }

    // CADA CELDA DE columnRow ES UN HBOX QUE ENVUELVE EL CONTENIDO DE SU COLUMNA
    private static VBox cell(HBox row, int column) {
        return (VBox) ((HBox) row.getChildren().get(column)).getChildren().getFirst();
    }

    private static String text(VBox cell, int line) {
        return ((Label) cell.getChildren().get(line)).getText();
    }

    private static List<String> texts(VBox cell) {
        return cell.getChildren().stream().map(Label.class::cast).map(Label::getText).toList();
    }

    private static <T> T runFx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(30, TimeUnit.SECONDS);
    }
}
