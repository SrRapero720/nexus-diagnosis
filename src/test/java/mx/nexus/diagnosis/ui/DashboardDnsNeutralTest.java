package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.ui.screens.DashboardScreen;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;

import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

// COMPRUEBA QUE UNA REDIRECCIÓN DNS/53 AISLADA SEA VISIBLE PERO NO SE ELEVE A ADVERTENCIA.
class DashboardDnsNeutralTest {

    @BeforeAll
    static void startFx() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {}
    }

    @Test
    void redirectedPort53StaysNeutralAndOutOfTheGeneralWarningBar() throws Exception {
        runFx(() -> {
            DashboardScreen view = new DashboardScreen();
            StackPane root = new StackPane(view.node());
            new Scene(root, 1200, 800);
            root.applyCss();
            Ip ip = Ip.parse("1.1.1.1");
            view.resolvers(List.of(Dns.of("Cloudflare", List.of(ip))));
            view.updateResolver(ip, "10 ms", "12 ms", DashboardScreen.DnsStatus.OK);
            DnsHealth redirected = new DnsHealth("Cloudflare", ip, false, false, true, true,
                    true, true, true, DnsHealth.Probe.SUPPORTED, DnsHealth.Probe.SUPPORTED, false, 1);

            view.updateDnsHealth(List.of(redirected));

            VBox card = (VBox) root.lookup("#dns-check-card");
            assertTrue(redirected.dns53Intercepted());
            assertFalse(card.getStyleClass().contains("nx-box-warn"));
            assertFalse(view.overviewNode().isVisible());
            assertTrue(root.lookupAll(".nx-state-neutral").stream()
                    .anyMatch(node -> "Canal DNS: DNS/53 redirigido por la red o el ISP"
                            .equals(node.getAccessibleText())));
            return null;
        });
    }

    private static <T> T runFx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get();
    }
}
