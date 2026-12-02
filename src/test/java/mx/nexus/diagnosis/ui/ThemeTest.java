package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.dialogs.SettingsDialog;

import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.components.ToggleSwitch;
import mx.nexus.diagnosis.data.State;

import mx.nexus.diagnosis.config.NexusConfig.Draft;
import javafx.application.Platform;
import javafx.css.PseudoClass;
import javafx.geometry.Insets;
import javafx.scene.Scene;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.ToggleGroup;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import org.junit.jupiter.api.Test;

import javax.imageio.ImageIO;
import java.awt.Font;
import java.awt.image.BufferedImage;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class ThemeTest {
    @Test
    void packagedGlyphsAndControlStatesSurviveTheApplicationStylesheet() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            Font solid;
            Font brands;
            try (var stream = Components.class.getResourceAsStream("/fonts/fa-solid-900.ttf")) {
                solid = Font.createFont(Font.TRUETYPE_FONT, stream);
            }
            try (var stream = Components.class.getResourceAsStream("/fonts/fa-brands-400.ttf")) {
                brands = Font.createFont(Font.TRUETYPE_FONT, stream);
            }
            FlowPane icons = new FlowPane(12, 12);
            for (Field field: Components.class.getDeclaredFields()) {
                if (!field.getName().startsWith("I_")) continue;
                String code = (String) field.get(null);
                Font font = Components.brandGlyph(code) ? brands : solid;
                assertTrue(font.canDisplay(code.charAt(0)), field.getName());
                Label glyph = Components.glyph(code, 18);
                glyph.setId(field.getName());
                VBox tile = new VBox(8, glyph, new Label(field.getName().substring(2)));
                tile.setPrefWidth(108);
                icons.getChildren().add(tile);
            }
            Button accent = Components.button("Apply", Components.I_CHECK, true);
            Button standard = Components.button("Cancel", Components.I_BACK, false);
            Button disabled = Components.button("Unavailable", Components.I_SAVE, true);
            disabled.setDisable(true);
            Button compact = Components.button("", Components.I_SETTING, true);
            compact.getStyleClass().add("nx-btn-icon");
            TextField input = new TextField("192.0.2.10");
            ToggleSwitch check = new ToggleSwitch("Automatic");
            check.setSelected(true);
            ToggleSwitch offSwitch = new ToggleSwitch("Manual");
            ToggleSwitch locked = new ToggleSwitch("Locked");
            locked.setDisable(true);
            ComboBox<String> combo = new ComboBox<>();
            combo.getItems().addAll("Cloudflare", "Google", "Quad9");
            combo.getSelectionModel().selectFirst();
            ToggleGroup group = new ToggleGroup();
            ToggleButton ipv4 = new ToggleButton("IPv4");
            ToggleButton ipv6 = new ToggleButton("IPv6");
            ipv4.setToggleGroup(group);
            ipv6.setToggleGroup(group);
            ipv4.setSelected(true);
            HBox segment = new HBox(ipv4, ipv6);
            segment.getStyleClass().add("nx-seg");
            Label title = Components.styled("Nexus components", "nx-card-title");
            // UNA TARJETA DESHABILITADA SE OSCURECE PERO SU TEXTO SIGUE LEGIBLE
            VBox off = Components.card(Components.card(8, Components.pill(State.DISABLED, "No aplica", ""),
                    Components.styled("Depende de una prueba fallida", "nx-sub")), Components.I_SHIELD, "Seguridad DNS", null, null);
            Components.boxState(off, State.DISABLED);
            VBox panel = Components.card(20, title, icons, new HBox(12, accent, standard, disabled, compact),
                    new HBox(12, input, combo, segment, check, offSwitch, locked),
                    Components.infoBox("Informative box with a wrapped explanation for the theme snapshot."),
                    new HBox(8, Components.pill(State.GOOD, "Conectado", ""), Components.pill(State.AMBER, "Sin respuesta", ""),
                            Components.pill(State.BAD, "Conflicto IP", ""), Components.pill(State.NEUTRAL, "Pendiente", ""),
                            Components.pill(State.DISABLED, "Deshabilitado", ""), Components.tag("6", "nx-tag-neutral"),
                            Components.badge("CGNAT"), Components.infoBox(State.AMBER, "Aviso")), off);
            StackPane root = new StackPane(panel);
            root.setPadding(new Insets(20));
            Scene scene = scene(root, 1100, 760);
            for (Field field: Components.class.getDeclaredFields()) {
                if (!field.getName().startsWith("I_")) continue;
                Label glyph = (Label) root.lookup("#" + field.getName());
                String family = Components.brandGlyph((String) field.get(null))
                        ? "Font Awesome 5 Brands Regular" : "Font Awesome 5 Free Solid";
                assertEquals(family, glyph.getFont().getFamily(), field.getName());
                assertEquals(18, glyph.getFont().getSize(), field.getName());
            }
            assertEquals(Color.web("#8C5DC4"), accent.getBackground().getFills().getFirst().getFill());
            assertEquals(Color.WHITE, accent.getTextFill());
            // TITULOS EN BOLD Y CUERPO EN SEMIBOLD, ELEGIDO POR NOMBRE DE FAMILIA PORQUE JAVAFX NO MAPEA EL PESO 600
            assertEquals("Segoe UI", title.getFont().getFamily());
            assertTrue(title.getFont().getStyle().contains("Bold"), title.getFont().getStyle());
            assertEquals("Segoe UI Semibold", check.getFont().getFamily(), "body text uses the semibold face");
            // SIN VENTANA VISIBLE EL PULGAR NO SE ANIMA: QUEDA DIRECTO EN SU EXTREMO
            Region track = (Region) check.lookup(".nx-switch-track");
            assertEquals(36, track.getWidth(), 0.5);
            assertEquals(20, track.getHeight(), 0.5);
            assertEquals(16, check.lookup(".nx-switch-thumb").getTranslateX(), 0.01);
            assertEquals(0, offSwitch.lookup(".nx-switch-thumb").getTranslateX(), 0.01);
            offSwitch.fire();
            assertEquals(16, offSwitch.lookup(".nx-switch-thumb").getTranslateX(), 0.01, "a hidden window snaps the thumb");
            assertNotEquals(accent.getBackground(), disabled.getBackground());
            assertEquals(40, compact.getWidth());
            assertEquals(40, compact.getHeight());
            assertEquals(36, standard.getHeight(), 0.5);
            double width = standard.getWidth();
            double height = standard.getHeight();
            standard.pseudoClassStateChanged(PseudoClass.getPseudoClass("focused"), true);
            root.applyCss();
            root.layout();
            assertEquals(width, standard.getWidth());
            assertEquals(height, standard.getHeight());
            snapshot(scene, "components");

            Button refresh = Components.button("Reanalizar", Components.I_REFRESH, false);
            HBox header = Components.cardHeader(Components.I_SPEED, "Ancho de banda",
                    Components.styled("Pulsa para medir usando un servidor de ancho de banda", "nx-sub"), refresh);
            StackPane headerOwner = new StackPane(header);
            scene(headerOwner, 370, 70);
            assertTrue(refresh.getWidth() >= refresh.prefWidth(-1) - 0.5,
                    "A long subtitle must not truncate the card action");

            for (int size: new int[]{1320, 560}) {
                SettingsDialog config = new SettingsDialog(Draft.current(), settings -> {}, () -> {}, null);
                StackPane owner = new StackPane();
                Scene configScene = scene(owner, size, 860);
                Runnable dismiss = Components.popup(owner, config.node(), 1100, 780, () -> {});
                owner.applyCss();
                owner.layout();
                snapshot(configScene, "config-" + size);
                ((ScrollPane) config.node().lookup("#config-scroll")).setVvalue(0.55);
                configScene.getRoot().layout();
                snapshot(configScene, "config-middle-" + size);
                dismiss.run();
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    static Scene scene(StackPane root, int width, int height) {
        Scene scene = new Scene(root, width, height);
        String palette = ".root {" + Components.tokens() + "}";
        scene.getStylesheets().add("data:text/css;base64," + Base64.getEncoder().encodeToString(palette.getBytes(StandardCharsets.UTF_8)));
        scene.getStylesheets().add(Components.class.getResource("/ui/nexus.css").toExternalForm());
        root.applyCss();
        root.layout();
        return scene;
    }

    static void snapshot(Scene scene, String name) throws Exception {
        if (System.getenv("NEXUS_THEME_TEST_SHOT") == null) return;
        saveSnapshot(scene.snapshot(null), name);
    }

    static void snapshot(Node node, String name) throws Exception {
        if (System.getenv("NEXUS_THEME_TEST_SHOT") == null) return;
        saveSnapshot(node.snapshot(null, null), name);
    }

    private static void saveSnapshot(WritableImage shot, String name) throws Exception {
        String directory = System.getenv("NEXUS_THEME_TEST_SHOT");
        if (directory == null) return;
        BufferedImage image = new BufferedImage((int) shot.getWidth(), (int) shot.getHeight(), BufferedImage.TYPE_INT_ARGB);
        for (int y = 0; y < image.getHeight(); y++)
            for (int x = 0; x < image.getWidth(); x++) image.setRGB(x, y, shot.getPixelReader().getArgb(x, y));
        Path target = Path.of(directory, name + ".png");
        Files.createDirectories(target.getParent());
        ImageIO.write(image, "png", target.toFile());
    }
}
