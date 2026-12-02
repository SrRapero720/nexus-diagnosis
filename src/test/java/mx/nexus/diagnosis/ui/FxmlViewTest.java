package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.support.Json;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.components.FxmlView;
import javafx.application.Platform;
import javafx.collections.ListChangeListener;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ToggleButton;
import javafx.scene.Node;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.util.Duration;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

class FxmlViewTest {
    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Test
    void everyDeclarativeLayoutLoadsAndHasNativeReflectionCoverage() throws Exception {
        Path resources = Path.of("src/main/resources");
        List<Path> layouts;
        try (var files = Files.walk(resources.resolve("ui"))) {
            layouts = files.filter(path -> path.toString().endsWith(".fxml")).sorted().toList();
        }
        assertFalse(layouts.isEmpty());
        String metadata = Files.readString(resources.resolve("META-INF/native-image/nexus-manual/reflect-config.json"));
        Map<String, Object> parsed = Json.object("{\"types\":" + metadata + "}");
        assertNotNull(parsed);
        Set<String> registered = new HashSet<>();
        for (Object value: (List<?>) parsed.get("types")) {
            Map<?, ?> entry = (Map<?, ?>) value;
            if (Boolean.TRUE.equals(entry.get("allPublicMethods")) && (Boolean.TRUE.equals(entry.get("allDeclaredConstructors")) || Boolean.TRUE.equals(entry.get("allPublicConstructors"))))
                registered.add((String) entry.get("name"));
        }
        FutureTask<Void> task = new FutureTask<>(() -> {
            Pattern imports = Pattern.compile("<\\?import ([^?]+)\\?>");
            Pattern elements = Pattern.compile("<([A-Z][A-Za-z0-9_$]*)(?=[\\s/>])");
            for (Path file: layouts) {
                String resource = "/" + resources.relativize(file).toString().replace('\\', '/');
                String xml = Files.readString(file);
                assertFalse(xml.contains("fx:controller"), resource);
                assertNotNull(new FxmlView(resource).root(), resource);
                List<String> packages = new ArrayList<>();
                var imported = imports.matcher(xml);
                while (imported.find()) packages.add(imported.group(1).strip());
                var nodes = elements.matcher(xml);
                while (nodes.find()) {
                    String simple = nodes.group(1);
                    Class<?> type = null;
                    for (String candidate: packages) {
                        if (!candidate.endsWith(".*") && !candidate.endsWith("." + simple)) continue;
                        String name = candidate.endsWith(".*") ? candidate.substring(0, candidate.length() - 1) + simple : candidate;
                        try { type = Class.forName(name); break; } catch (ClassNotFoundException ignored) {}
                    }
                    assertNotNull(type, resource + ": " + simple);
                    while (type != null && type.getName().startsWith("javafx.")) {
                        assertTrue(registered.contains(type.getName()), resource + ": native metadata missing for " + type.getName());
                        type = type.getSuperclass();
                    }
                }
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    @Test
    void tooltipDelayAndStateUpdatesPreserveAccessibilityWithoutCssChurn() throws Exception {
        FutureTask<Void> task = new FutureTask<>(() -> {
            assertEquals(Duration.millis(500), Components.tooltip().getShowDelay());
            assertTrue(Components.tooltip().isWrapText());
            assertEquals(0, Components.tooltip().getMinWidth());
            assertEquals(360, Components.tooltip().getMaxWidth());
            assertEquals(Region.USE_COMPUTED_SIZE, Components.tooltip("Breve").getPrefWidth());
            Button action = Components.iconButton(Components.I_SETTING, "Ajustes", () -> {});
            assertEquals(Duration.millis(500), action.getTooltip().getShowDelay());
            assertEquals("Ajustes", action.getAccessibleText());
            Button counted = Components.button("", null, Components.badge("6"), false);
            Label caption = (Label) ((HBox) counted.getGraphic()).getChildren().getFirst();
            assertFalse(caption.isManaged());
            counted.setText("Servidores");
            assertEquals("Servidores", caption.getText());
            assertTrue(caption.isManaged());
            Label glyph = new Label();
            Components.StatePill pill = new Components.StatePill(glyph, glyph, glyph);
            pill.set(State.GOOD, "Primera evidencia");
            int[] changes = {0};
            glyph.getStyleClass().addListener((ListChangeListener<String>) ignored -> changes[0]++);
            pill.set(State.GOOD, "Evidencia actualizada");
            assertEquals(0, changes[0]);
            assertEquals("Evidencia actualizada", glyph.getAccessibleText());
            return null;
        });
        Platform.runLater(task);
        task.get(10, TimeUnit.SECONDS);
    }

    // EL BOTON DE INFORMACION VA JUNTO AL TITULO Y SU CAJA, OCULTA AL INICIO, QUEDA ENTRE LA CABECERA Y EL CUERPO
    @Test
    void infoChipTogglesItsBoxBetweenHeaderAndBody() throws Exception {
        FutureTask<Void> task = new FutureTask<>(() -> {
            Label body = new Label("Cuerpo");
            VBox card = Components.info(Components.card(Components.card(12, body), Components.I_HEART, "Ping", null, null),
                    "Explicación breve");
            Label box = (Label) card.lookup(".nx-card-info");
            assertSame(box, card.getChildren().get(1));
            assertSame(body, card.getChildren().get(2));
            assertEquals("Explicación breve", box.getText());
            assertFalse(box.isVisible() || box.isManaged());
            Node title = card.lookup(".nx-card-title");
            ToggleButton chip = (ToggleButton) card.lookup(".nx-info-chip");
            assertSame(title.getParent(), chip.getParent(), "the chip sits right after the title");
            assertEquals("Más información", chip.getAccessibleText());
            chip.fire();
            assertTrue(box.isVisible() && box.isManaged());
            chip.fire();
            assertFalse(box.isVisible());
            return null;
        });
        Platform.runLater(task);
        task.get(10, TimeUnit.SECONDS);
    }

    @Test
    void closingOwnerDismissesAllDialogsAndReleasesBoundSizes() throws Exception {
        FutureTask<Void> task = new FutureTask<>(() -> {
            Button original = new Button("Main");
            StackPane owner = new StackPane(original);
            List<Integer> closed = new ArrayList<>();
            VBox first = new VBox(), second = new VBox();
            Components.popup(owner, first, 400, 300, () -> closed.add(1));
            Components.popup(owner, second, 400, 300, () -> closed.add(2));
            Components.dismissPopups(owner);
            Components.dismissPopups(owner);
            assertEquals(List.of(2, 1), closed);
            assertEquals(List.of(original), owner.getChildren());
            assertFalse(original.isDisabled());
            assertFalse(first.maxWidthProperty().isBound());
            assertFalse(second.maxHeightProperty().isBound());
            return null;
        });
        Platform.runLater(task);
        task.get(10, TimeUnit.SECONDS);
    }
}
