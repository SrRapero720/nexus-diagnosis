package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.dialogs.EventLogDialog;

import mx.nexus.diagnosis.ui.components.Components;

import mx.nexus.diagnosis.backend.result.EventLog;
import mx.nexus.diagnosis.backend.result.EventLog.Kind;
import mx.nexus.diagnosis.report.State;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.image.WritableImage;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class EventLogDialogTest {
    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); }
        catch (IllegalStateException ignored) {}
    }

    @Test
    void overlayFitsNarrowAndWideScenesAndClosesWithoutAnotherWindow() throws Exception {
        FutureTask<Void> task = new FutureTask<>(() -> {
            for (int width: new int[]{1320, 560}) {
                Button opener = new Button("REGISTRO DE EVENTOS");
                StackPane frame = new StackPane(opener);
                StackPane root = new StackPane(frame);
                root.getStyleClass().add("nx-app-bg");
                Scene scene = new Scene(root, width, width == 560 ? 520 : 860);
                String palette = ".root {" + Components.tokens() + "}";
                scene.getStylesheets().add("data:text/css;base64," + Base64.getEncoder().encodeToString(palette.getBytes(StandardCharsets.UTF_8)));
                scene.getStylesheets().add(EventLogDialog.class.getResource("/ui/nexus.css").toExternalForm());
                List<Button> exports = new ArrayList<>();
                EventLogDialog view = new EventLogDialog(root, exports::add);
                EventLog log = sample();
                view.refresh(log, false);
                root.applyCss();
                root.layout();
                assertTrue(frame.isDisabled());
                assertSame(scene, root.lookup("#event-log-overlay").getScene());
                var panel = root.lookup("#event-log-dialog");
                var bounds = panel.localToScene(panel.getBoundsInLocal());
                assertTrue(bounds.getMinX() >= 0 && bounds.getMaxX() <= width);
                assertTrue(bounds.getMinY() >= 0 && bounds.getMaxY() <= scene.getHeight());
                Button save = (Button) root.lookup("#report-button");
                Button close = (Button) root.lookup("#event-log-close");
                assertSame(close.getParent(), save.getParent());
                assertTrue(save.localToScene(save.getBoundsInLocal()).getMaxX()
                        < close.localToScene(close.getBoundsInLocal()).getMinX());
                save.fire();
                assertEquals(List.of(save), exports);
                assertTrue(view.showing());
                assertFalse(root.lookupAll(".nx-value-title").isEmpty());
                assertTrue(root.lookupAll(".nx-state-badge").stream().filter(Label.class::isInstance)
                        .map(Label.class::cast).anyMatch(label -> label.getText().equals("1 resuelto")));
                assertTrue(root.lookupAll(".nx-event-row .nx-state-badge").stream().filter(Label.class::isInstance)
                        .map(Label.class::cast).anyMatch(label -> label.getText().equals("RESUELTO")));
                var visibleEvents = root.lookupAll(".nx-event-row");
                assertFalse(visibleEvents.isEmpty());
                for (var node: visibleEvents) {
                    Region event = (Region) node;
                    String stateClass = event.getStyleClass().stream()
                            .filter(style -> style.startsWith("nx-state-"))
                            .findFirst().orElseThrow();
                    Region badge = (Region) root.lookup(".nx-state-badge." + stateClass);
                    assertNotNull(badge);
                    var widths = event.getBorder().getStrokes().getFirst().getWidths();
                    assertEquals(widths.getTop(), widths.getLeft());
                    assertEquals(badge.getBackground().getFills().getFirst().getFill(),
                            event.getBackground().getFills().getFirst().getFill());
                    assertEquals(badge.getBorder().getStrokes().getFirst().getTopStroke(),
                            event.getBorder().getStrokes().getFirst().getTopStroke());
                }

                String directory = System.getenv("NEXUS_EVENT_TEST_SHOT");
                if (directory != null) {
                    WritableImage shot = scene.snapshot(null);
                    BufferedImage image = new BufferedImage((int) shot.getWidth(), (int) shot.getHeight(), BufferedImage.TYPE_INT_ARGB);
                    for (int y = 0; y < image.getHeight(); y++)
                        for (int x = 0; x < image.getWidth(); x++) image.setRGB(x, y, shot.getPixelReader().getArgb(x, y));
                    Path target = Path.of(directory, "event-log-" + width + ".png");
                    Files.createDirectories(target.getParent());
                    ImageIO.write(image, "png", target.toFile());
                }
                if (width == 560) {
                    root.lookup("#event-log-overlay").fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.ESCAPE, false, false, false, false));
                } else ((Button) root.lookup("#event-log-close")).fire();
                assertFalse(view.showing());
                assertFalse(frame.isDisabled());
            }
            return null;
        });
        Platform.runLater(task);
        task.get(20, TimeUnit.SECONDS);
    }

    private static EventLog sample() {
        EventLog log = new EventLog();
        long at = 1_788_396_600_000L;
        log.observe("gateway", Kind.GATEWAY, State.BAD, "Puerta de enlace inaccesible", "Puerta de enlace restablecida",
                "Ethernet · 192.168.1.1 no responde por ARP · Código de Windows 67.", at);
        log.observe("dns", Kind.DNS, State.BAD, "DNS sin respuesta", "DNS vuelve a responder",
                "Cloudflare · 1.1.1.1 · example.com: respondieron 0/3 consultas en 6000 ms · Límite por consulta 2000 ms.", at + 1000);
        log.observe("internet", Kind.INTERNET, State.BAD, "Sin acceso a internet en los destinos comprobados", "Acceso a internet recuperado",
                "example.com · 192.0.2.1:443 · TCP sin conexión.", at + 2000);
        log.observe("gateway", Kind.GATEWAY, State.GOOD, "", "Puerta de enlace restablecida",
                "Ethernet · 192.168.1.1 responde por ARP · MAC 00:11:22:33:44:55.", at + 30_000);
        log.observe("internet", Kind.INTERNET, State.GOOD, "", "Acceso a internet recuperado",
                "example.com · 192.0.2.1:443 · TCP 12 ms, TLS 24 ms.", at + 31_000);
        log.observe("dns", Kind.DNS, State.GOOD, "", "DNS vuelve a responder",
                "Cloudflare · 1.1.1.1 · example.com: respondieron 3/3 consultas en 18 ms.", at + 32_000);
        log.settle(at + 45_000);
        log.observe("ping", Kind.PING, State.AMBER, "Pérdida de paquetes en el ping", "Ping restablecido",
                "example.com (192.0.2.8) · 4 paquetes sin respuesta en 7 s · Límite DNS + ping 1500 ms.", at + 50_000);
        return log;
    }
}
