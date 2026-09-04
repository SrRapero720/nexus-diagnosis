package com.nexus.diagnosis.ui;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;

import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.data.DnsHealth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Comprueba que una redirección DNS/53 aislada sea visible pero no se eleve a advertencia. */
class DashboardDnsNeutralTest {

    @BeforeAll
    static void startFx() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {
        }
    }

    @Test
    void redirectedPort53StaysNeutralAndOutOfTheGeneralWarningBar() throws Exception {
        runFx(() -> {
            DashboardView view = new DashboardView();
            StackPane root = new StackPane(view.node());
            new Scene(root, 1200, 800);
            root.applyCss();
            String ip = "1.1.1.1";
            view.setResolvers(List.of(new Settings.Resolver("Cloudflare", ip)));
            view.updateResolver(ip, "10 ms", "12 ms", DashboardView.DnsStatus.OK);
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
