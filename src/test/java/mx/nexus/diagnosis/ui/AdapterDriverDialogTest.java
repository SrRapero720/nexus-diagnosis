package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.ui.dialogs.AdapterDriverDialog;

import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import javafx.application.Platform;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import mx.nexus.diagnosis.ui.components.ToggleSwitch;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.Region;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class AdapterDriverDialogTest {
    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); }
        catch (IllegalStateException ignored) {}
    }

    @Test
    void dynamicMetadataKeepsUnknownOptionsReadOnlyAndAppliesOnlyChanges() throws Exception {
        fx(() -> {
            StackPane root = new StackPane(new StackPane());
            ThemeTest.scene(root, 900, 860);
            List<AdapterDriver.Edit> edits = new ArrayList<>();
            List<Boolean> closed = new ArrayList<>();
            AdapterDriver.Snapshot snapshot = snapshot();
            AdapterDriverDialog.settings(root, snapshot, edits::add, () -> closed.add(true));
            root.applyCss();
            root.layout();
            Button apply = (Button) root.lookup("#adapter-driver-settings-apply");
            assertTrue(apply.isDisabled());
            TextField readOnly = (TextField) setting(root, "UndocumentedSetting");
            assertFalse(readOnly.isEditable());
            assertFalse(((TextField) setting(root, "IncompleteNumber")).isEditable());
            assertEquals(2, root.lookupAll("#adapter-driver-readonly").size());
            for (Node node: root.lookupAll("#adapter-driver-readonly")) {
                Label status = (Label) node;
                assertEquals("Solo lectura", status.getText());
                assertTrue(status.getStyleClass().contains("nx-badge"));
                HBox heading = assertInstanceOf(HBox.class, status.getParent());
                assertEquals(status, heading.getChildren().getLast());
                assertTrue(heading.getChildren().getFirst() instanceof Label);
            }
            assertTrue(root.lookupAll(".label").stream().map(Label.class::cast)
                    .filter(label -> "Sólo lectura".equals(label.getText()))
                    .allMatch(label -> label.getStyleClass().contains("nx-badge")));
            @SuppressWarnings("unchecked")
            ComboBox<AdapterDriver.Choice> mode = (ComboBox<AdapterDriver.Choice>) setting(root, "*SpeedDuplex");
            mode.setValue(snapshot.settings().getFirst().choices().getLast());
            ((ToggleSwitch) root.lookup("#adapter-driver-restart")).setSelected(false);
            assertFalse(apply.isDisabled());
            apply.fire();
            assertEquals(1, edits.size());
            assertEquals(List.of(new AdapterDriver.Change("*SpeedDuplex", List.of("0"), List.of("6"))),
                    edits.getFirst().changes());
            assertEquals(snapshot.target(), edits.getFirst().target());
            assertEquals(snapshot.deviceId(), edits.getFirst().deviceId());
            assertFalse(edits.getFirst().restart());
            assertEquals(List.of(true), closed);
            assertNull(root.lookup("#adapter-driver-settings-popup"));
            return null;
        });
    }

    @Test
    void invalidNumbersStayInDialogAndNeverReachTheApplyCallback() throws Exception {
        fx(() -> {
            StackPane root = new StackPane(new StackPane());
            ThemeTest.scene(root, 900, 860);
            List<AdapterDriver.Edit> edits = new ArrayList<>();
            AdapterDriverDialog.settings(root, snapshot(), edits::add, () -> {});
            root.applyCss();
            root.layout();
            TextField number = (TextField) setting(root, "TransmitBuffers");
            Button apply = (Button) root.lookup("#adapter-driver-settings-apply");
            for (String invalid: List.of("-1", "4097", "65", "invalid", "")) {
                number.setText(invalid);
                apply.fire();
                assertNotNull(root.lookup("#adapter-driver-settings-popup"));
                assertTrue(edits.isEmpty());
                assertFalse(((Label) root.lookup("#adapter-driver-settings-error")).getText().isBlank());
            }
            number.setText("128");
            TextField text = (TextField) setting(root, "DriverLabel");
            for (String invalid: List.of("a".repeat(33), "")) {
                text.setText(invalid);
                apply.fire();
                assertNotNull(root.lookup("#adapter-driver-settings-popup"));
                assertTrue(edits.isEmpty());
            }
            text.setText("Marvell");
            number.setText("256");
            apply.fire();
            assertEquals(1, edits.size());
            assertEquals(List.of(new AdapterDriver.Change("TransmitBuffers", List.of("128"), List.of("256"))),
                    edits.getFirst().changes());
            assertTrue(edits.getFirst().restart());
            return null;
        });
    }

    @Test
    void textRequirementsComeFromMetadataAndRejectLowercaseBeforeApply() throws Exception {
        fx(() -> {
            StackPane root = new StackPane(new StackPane());
            ThemeTest.scene(root, 900, 860);
            List<AdapterDriver.Edit> edits = new ArrayList<>();
            AdapterDriver.Snapshot source = snapshot();
            AdapterDriver.Setting required = new AdapterDriver.Setting("ProfileCode", "Código de perfil", List.of("ABC"),
                    AdapterDriver.Kind.TEXT, List.of(), null, null, null, 8, "", false, true);
            AdapterDriver.Snapshot restricted = new AdapterDriver.Snapshot(source.target(), source.deviceId(), source.name(),
                    source.capturedAt(), List.of(required), source.values(), source.notes());
            AdapterDriverDialog.settings(root, restricted, edits::add, () -> {});
            root.applyCss();
            root.layout();
            Label help = (Label) root.lookup("#adapter-driver-setting-help");
            assertTrue(help.getText().contains("No puede quedar vacío"));
            assertTrue(help.getText().contains("Solo mayúsculas"));
            TextField text = (TextField) setting(root, "ProfileCode");
            Button apply = (Button) root.lookup("#adapter-driver-settings-apply");
            for (String invalid: List.of("", "lower")) {
                text.setText(invalid);
                apply.fire();
                assertTrue(edits.isEmpty());
                assertNotNull(root.lookup("#adapter-driver-settings-popup"));
            }
            text.setText("UPPER");
            apply.fire();
            assertEquals(List.of("UPPER"), edits.getFirst().changes().getFirst().values());
            return null;
        });
    }

    @Test
    void reportPreservesEveryValueAndDistinguishesMissingAndEmptyValues() throws Exception {
        fx(() -> {
            StackPane root = new StackPane(new StackPane());
            ThemeTest.scene(root, 1100, 860);
            AdapterDriver.Snapshot snapshot = snapshot();
            AdapterDriverDialog.report(root, snapshot, () -> {});
            root.applyCss();
            root.layout();
            @SuppressWarnings("unchecked")
            TableView<AdapterDriver.Value> table = (TableView<AdapterDriver.Value>) root.lookup("#adapter-driver-report-table");
            assertTrue(table.getItems().containsAll(snapshot.values()));
            assertEquals(snapshot.values().size() + snapshot.notes().size(), table.getItems().size());
            TextArea detail = (TextArea) root.lookup("#adapter-driver-report-detail");
            TextField filter = (TextField) root.lookup("#adapter-driver-report-filter");
            filter.setText("RawNull");
            assertEquals(1, table.getItems().size());
            table.getSelectionModel().selectFirst();
            assertEquals("(nulo)", detail.getText());
            filter.setText("RawEmpty");
            table.getSelectionModel().selectFirst();
            assertEquals("(vacío)", detail.getText());
            filter.setText("raw bytes");
            assertEquals(1, table.getItems().size());
            table.getSelectionModel().selectFirst();
            assertEquals(snapshot.values().getLast().value(), detail.getText());
            assertFalse(((Button) root.lookup("#adapter-driver-report-copy")).isDisabled());
            filter.clear();
            table.getSortOrder().add(table.getColumns().get(1));
            assertEquals(snapshot.values().size() + snapshot.notes().size(), table.getItems().size());
            ((Button) root.lookup("#adapter-driver-report-close")).fire();
            return null;
        });
    }

    @Test
    void settingsAndReportRemainUsableAtNarrowAndWideWidths() throws Exception {
        fx(() -> {
            for (int width: new int[]{560, 1100}) {
                StackPane root = new StackPane(new StackPane());
                Scene scene = ThemeTest.scene(root, width, 860);
                AdapterDriverDialog.settings(root, snapshot(), ignored -> {}, () -> {});
                root.applyCss();
                root.layout();
                Bounds popup = root.lookup("#adapter-driver-settings-popup").localToScene(
                        root.lookup("#adapter-driver-settings-popup").getBoundsInLocal());
                for (Node editor: root.lookupAll("#adapter-driver-setting")) {
                    Bounds bounds = editor.localToScene(editor.getBoundsInLocal());
                    assertTrue(bounds.getMinX() >= popup.getMinX());
                    assertTrue(bounds.getMaxX() <= popup.getMaxX());
                }
                ThemeTest.snapshot(scene, "adapter-driver-settings-" + width);
                ((Button) root.lookup("#adapter-driver-settings-cancel")).fire();
                AdapterDriverDialog.report(root, snapshot(), () -> {});
                root.applyCss();
                root.layout();
                TableView<?> table = (TableView<?>) root.lookup("#adapter-driver-report-table");
                assertTrue(table.getHeight() >= 120);
                assertTrue(table.getWidth() <= root.getWidth() - 40);
                table.getSelectionModel().select(3);
                root.applyCss();
                root.layout();
                TextArea detail = (TextArea) root.lookup("#adapter-driver-report-detail");
                assertEquals(snapshot().values().getLast().value(), detail.getText());
                for (String selector: List.of(".scroll-pane", ".viewport", ".content")) {
                    Region layer = (Region) detail.lookup(selector);
                    assertNotNull(layer);
                    assertEquals(Color.TRANSPARENT, layer.getBackground().getFills().getFirst().getFill(), selector);
                }
                Region viewport = (Region) detail.lookup(".viewport");
                Bounds viewportBounds = viewport.localToScene(viewport.getBoundsInLocal());
                WritableImage image = scene.snapshot(null);
                double darkest = 1;
                for (int x = (int) viewportBounds.getMaxX() - 12; x < viewportBounds.getMaxX() - 4; x++)
                    for (int y = (int) viewportBounds.getMaxY() - 12; y < viewportBounds.getMaxY() - 4; y++)
                        darkest = Math.min(darkest, image.getPixelReader().getColor(x, y).getBrightness());
                assertTrue(darkest < 0.5, "the populated value viewport must inherit the dark modal background");
                ThemeTest.snapshot(scene, "adapter-driver-report-" + width);
                ((Button) root.lookup("#adapter-driver-report-close")).fire();
            }
            return null;
        });
    }

    private static Node setting(StackPane root, String key) {
        return root.lookupAll("#adapter-driver-setting").stream().filter(node -> key.equals(node.getUserData()))
                .findFirst().orElseThrow();
    }

    private static AdapterDriver.Snapshot snapshot() {
        return new AdapterDriver.Snapshot(new Adapter.Target(7, "{12345678-1234-1234-1234-123456789ABC}"),
                "PCI\\VEN_1D6A&DEV_07B1\\TEST", "Ethernet · Marvell AQtion 10Gbit Network Adapter", 1_783_296_000_000L,
                List.of(new AdapterDriver.Setting("*SpeedDuplex", "Velocidad y dúplex", List.of("0"), AdapterDriver.Kind.CHOICE,
                                List.of(new AdapterDriver.Choice("0", "Negociación automática"),
                                        new AdapterDriver.Choice("6", "1 Gbps, dúplex completo")), null, null, null, null, "", false, false),
                        new AdapterDriver.Setting("TransmitBuffers", "Búferes de transmisión", List.of("128"),
                                AdapterDriver.Kind.NUMBER, List.of(), 64L, 4096L, 64L, null, "", false, false),
                        new AdapterDriver.Setting("DriverLabel", "Etiqueta publicada por el controlador", List.of("Marvell"),
                                AdapterDriver.Kind.TEXT, List.of(), null, null, null, 32, "", false, false),
                        new AdapterDriver.Setting("UndocumentedSetting", "Propiedad sin metadatos de edición", List.of("42"),
                                AdapterDriver.Kind.READ_ONLY, List.of(), null, null, null, null,
                                "El controlador no publica los valores permitidos.", false, false),
                        new AdapterDriver.Setting("IncompleteNumber", "Número sin intervalo publicado", List.of("8"),
                                AdapterDriver.Kind.NUMBER, List.of(), 1L, 16L, null, null, "", false, false)),
                List.of(new AdapterDriver.Value("PnP", "RawNull", "String", null),
                        new AdapterDriver.Value("PnP", "RawEmpty", "String", ""),
                        new AdapterDriver.Value("Estadísticas", "ReceivedErrors", "UInt64", "3"),
                        new AdapterDriver.Value("Controlador", "Raw bytes", "Byte[]", "00 01 02 03 04 05 ".repeat(200))),
                List.of("El controlador no expone el estado de una función opcional."));
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(20, TimeUnit.SECONDS);
    }
}
