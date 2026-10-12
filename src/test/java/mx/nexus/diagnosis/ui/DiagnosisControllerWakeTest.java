package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.TextField;
import javafx.scene.layout.StackPane;
import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class DiagnosisControllerWakeTest {
    @Test
    void unknownRemoteMacOpensAnEditablePromptAndCancellationDoesNotSend() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> test = new FutureTask<>(() -> {
            DiagnosisController controller = new DiagnosisController();
            try {
                StackPane root = controller.node();
                ThemeTest.scene(root, 1100, 800);
                var device = new Device("", Ip.parse("192.168.0.67"), null, false, null, null, List.of(), "Remote PC", DeviceKind.DESKTOP,
                        "", "", HostEvidence.NONE, Device.Presence.UNRESPONSIVE, 0, 0);
                Method wake = DiagnosisController.class.getDeclaredMethod("wakeDevice", String.class, Device.class);
                wake.setAccessible(true);
                wake.invoke(controller, "vpn:59:test:net:192.168.0.0/24", device);
                var panel = root.lookup("#wake-mac-dialog");
                assertNotNull(panel);
                TextField mac = (TextField) panel.lookup("#wake-mac");
                Button send = panel.lookupAll(".button").stream().map(Button.class::cast)
                        .filter(button -> "Enviar WoL".equals(button.getText())).findFirst().orElseThrow();
                assertTrue(send.isDisabled());
                mac.setText("FF:FF:FF:FF:FF:FF");
                assertTrue(send.isDisabled());
                mac.setText("02-11-22-33-44-55");
                assertFalse(send.isDisabled());
                root.applyCss(); root.layout();
                ThemeTest.snapshot(panel, "wake-remote-mac");
                panel.lookupAll(".button").stream().map(Button.class::cast)
                        .filter(button -> "Cancelar".equals(button.getText())).findFirst().orElseThrow().fire();
                assertNull(root.lookup("#wake-mac-dialog"));
            } finally { controller.close(); }
            return null;
        });
        Platform.runLater(test);
        test.get(20, TimeUnit.SECONDS);
    }
}
