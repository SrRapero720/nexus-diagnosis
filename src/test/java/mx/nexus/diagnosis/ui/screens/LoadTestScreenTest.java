package mx.nexus.diagnosis.ui.screens;

import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.orchestrator.NetworkDiagnosis;
import mx.nexus.diagnosis.orchestrator.Orchestrator;
import mx.nexus.diagnosis.ui.components.Components;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.image.WritableImage;
import javafx.scene.paint.Color;
import org.junit.jupiter.api.Test;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javax.imageio.ImageIO;
import static org.junit.jupiter.api.Assertions.*;

class LoadTestScreenTest {
    @Test
    void loadScreenRetainsThemeAndLayoutAtWideAndNarrowSizesWithoutSending() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            for (int width: new int[]{1320, 560}) {
                try (Orchestrator orchestrator = new Orchestrator();
                     LoadTestScreen screen = new LoadTestScreen(new NetworkDiagnosis(), orchestrator, null, () -> {}, false)) {
                    screen.render(List.of(new Device("lan:4:1", Ip.parse("192.168.1.25"), Mac.parse("00:11:22:33:44:55"), false,
                            Ip.parse("2806:2f0:1234::25"), Ip.parse("fe80::25%4"), List.of(), "Printer", DeviceKind.PRINTER, "HP-Office", "HP",
                            HostEvidence.NONE, Device.Presence.OBSERVED, 1, 0)));
                    Scene scene = new Scene((Parent) screen.node(), width, 800, Color.web(Components.SIDE));
                    String palette = ".root {" + Components.tokens() + "}";
                    scene.getStylesheets().add("data:text/css;base64," + Base64.getEncoder().encodeToString(palette.getBytes(StandardCharsets.UTF_8)));
                    scene.getStylesheets().add(Components.class.getResource("/ui/nexus.css").toExternalForm());
                    scene.getRoot().applyCss();
                    scene.getRoot().layout();
                    Button button = (Button) scene.lookup("#saturate-button");
                    assertNotNull(button);
                    assertTrue(button.isDisabled());
                    assertTrue(button.getWidth() >= 180);
                    Path output = Path.of("build/reports/rewrite-ui/load-" + width + ".png");
                    Files.createDirectories(output.getParent());
                    WritableImage image = scene.snapshot(null);
                    BufferedImage saved = new BufferedImage((int) image.getWidth(), (int) image.getHeight(), BufferedImage.TYPE_INT_ARGB);
                    for (int y = 0; y < saved.getHeight(); y++) for (int x = 0; x < saved.getWidth(); x++)
                        saved.setRGB(x, y, image.getPixelReader().getArgb(x, y));
                    ImageIO.write(saved, "png", output.toFile());
                }
            }
            return null;
        });
        Platform.runLater(task);
        task.get(20, TimeUnit.SECONDS);
    }
}
