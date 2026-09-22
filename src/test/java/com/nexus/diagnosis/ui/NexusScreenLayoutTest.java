package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.nexus.Device;
import com.nexus.diagnosis.nexus.Group;
import com.nexus.diagnosis.nexus.Slot;
import com.nexus.diagnosis.ui.screens.NexusClientScreen;
import com.nexus.diagnosis.ui.screens.NexusOrchestratorScreen;
import javafx.application.Platform;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.List;
import java.util.HashSet;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

class NexusScreenLayoutTest {
    @Test
    void liveStylesKeepNexusControlsInsideTheirCardsAtNarrowAndWideWidths() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
        FutureTask<Void> task = new FutureTask<>(() -> {
            for (int width: new int[]{560, 1320}) {
                NexusClientScreen client = new NexusClientScreen(() -> {});
                client.close();
                NexusOrchestratorScreen orchestrator = new NexusOrchestratorScreen(() -> {});
                orchestrator.close();
                Group group = new Group("Prueba de distribución", "192.168.50", 20, 20);
                group.slots().getFirst().occupancy(Slot.Occupancy.FREE_NO_EVIDENCE);
                Method addGroup = NexusOrchestratorScreen.class.getDeclaredMethod("addGroup", Group.class);
                addGroup.setAccessible(true);
                addGroup.invoke(orchestrator, group);
                Device device = new Device(903);
                device.update("CLIENTE-DE-DIAGNOSTICO", "client", "192.168.50.20", "AA:BB:CC:DD:EE:03",
                        true, true, true, "orchestrator", "", "", 1);
                Method attach = NexusOrchestratorScreen.class.getDeclaredMethod("attach", Device.class);
                attach.setAccessible(true);
                attach.invoke(orchestrator, device);
                group.assign(device, group.slots().getFirst());
                for (Node screen: List.of(client.node(), orchestrator.node())) {
                    StackPane root = new StackPane(screen);
                    Scene scene = ThemeTest.scene(root, width, 900);
                    ScrollPane scroll = (ScrollPane) ((VBox) screen).getChildren().getLast();
                    assertTrue(scroll.getContent().getLayoutBounds().getWidth() <= scroll.getViewportBounds().getWidth() + 1,
                            "The screen must not force horizontal scrolling at " + width);
                    var controls = new HashSet<>(root.lookupAll(".text-field"));
                    controls.addAll(root.lookupAll(".button"));
                    assertTrue(controls.size() >= 2);
                    for (Node control: controls) {
                        if (!(control instanceof TextField) && !(control instanceof Button)) continue;
                        Parent card = control.getParent();
                        while (card != null && !card.getStyleClass().contains("nx-card")) card = card.getParent();
                        if (card == null) continue;
                        Bounds outer = card.localToScene(card.getBoundsInLocal());
                        Bounds inner = control.localToScene(control.getBoundsInLocal());
                        assertTrue(inner.getMinX() >= outer.getMinX() - 1 && inner.getMaxX() <= outer.getMaxX() + 1,
                                control.getClass().getSimpleName() + " " + control.getId() + " escapes its card at " + width);
                        if ("nexus-add-group".equals(control.getId())) {
                            Button button = (Button) control;
                            assertTrue(button.getWidth() >= button.prefWidth(-1) - 1, "The create group action must remain readable");
                        }
                    }
                    ThemeTest.snapshot(scene, (screen == client.node() ? "nexus-client-" : "nexus-orchestrator-") + width);
                    if (screen == orchestrator.node()) {
                        Node groupCard = root.lookup(".nx-nexus-slot").getParent().getParent();
                        ThemeTest.snapshot(groupCard, "nexus-orchestrator-groups-" + width);
                    }
                }
            }
            return null;
        });
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }
}
