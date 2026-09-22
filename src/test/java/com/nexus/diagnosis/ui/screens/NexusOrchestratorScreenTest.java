package com.nexus.diagnosis.ui.screens;

import com.nexus.diagnosis.nexus.Device;
import com.nexus.diagnosis.nexus.Group;
import com.nexus.diagnosis.nexus.Slot;
import com.nexus.diagnosis.config.DnsPreset;
import com.nexus.diagnosis.ui.components.DnsEditor;
import com.nexus.diagnosis.ui.screens.NexusOrchestratorScreen;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;

import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.layout.StackPane;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NexusOrchestratorScreenTest {
    @BeforeAll
    static void startFx() throws Exception {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {}
    }

    @Test
    void slotsReuseOneStatusAndDoNotShowDropInstructions() throws Exception {
        runFx(() -> {
            NexusOrchestratorScreen view = new NexusOrchestratorScreen(() -> {});
            try {
                Group group = new Group("Prueba", "192.168.50", 20, 21);
                Method addGroup = NexusOrchestratorScreen.class.getDeclaredMethod("addGroup", Group.class);
                addGroup.setAccessible(true);
                addGroup.invoke(view, group);
                StackPane root = new StackPane(view.node());
                new Scene(root, 1000, 700);
                root.applyCss();
                root.layout();

                assertNotNull(root.lookup("#nexus-service"));
                List<Label> states = root.lookupAll(".nx-nexus-slot-state").stream()
                        .map(Label.class::cast).toList();
                assertEquals(2, states.size());
                assertTrue(states.stream().allMatch(label -> "SIN VERIFICAR".equals(label.getText())));
                assertFalse(visibleText(root).contains("Sin respuesta observada"));
                assertFalse(visibleText(root).contains("Suelte aquí un dispositivo"));

                group.slots().getFirst().occupancy(Slot.Occupancy.FREE_NO_EVIDENCE);
                group.slots().getLast().occupancy(Slot.Occupancy.OCCUPIED);
                assertTrue(states.stream().anyMatch(label -> "LIBRE".equals(label.getText())));
                Label blocked = states.stream().filter(label -> "BLOQUEADO".equals(label.getText())).findFirst().orElseThrow();
                assertFalse(blocked.getTooltip().getText().isBlank());
            } finally {
                view.close();
            }
            return null;
        });
    }

    @Test
    void groupRangeAcceptsOnlyTheLastOctets() throws Exception {
        runFx(() -> {
            NexusOrchestratorScreen view = new NexusOrchestratorScreen(() -> {});
            try {
                StackPane root = new StackPane(view.node());
                new Scene(root, 1000, 700);
                root.applyCss();
                TextField range = (TextField) view.node().lookup("#nexus-group-range");
                range.setText("20-30");
                assertEquals("20-30", range.getText());
                range.setText("192.168.1.20-30");
                assertEquals("20-30", range.getText());
            } finally {
                view.close();
            }
            return null;
        });
    }

    @Test
    void globalTemporaryIpv6LocksIndividualsWithoutOverwritingTheirPreference() throws Exception {
        runFx(() -> {
            NexusOrchestratorScreen view = new NexusOrchestratorScreen(() -> {});
            view.close();
            try {
                Field prefix = NexusOrchestratorScreen.class.getDeclaredField("delegatedPrefix");
                prefix.setAccessible(true);
                prefix.set(view, "2001:db8:50::/64");
                StackPane root = new StackPane(view.node());
                new Scene(root, 1000, 700);
                Field globalField = NexusOrchestratorScreen.class.getDeclaredField("temporaryIpv6All");
                globalField.setAccessible(true);
                CheckBox global = (CheckBox) globalField.get(view);
                global.setDisable(false);

                Device device = new Device(901);
                device.update("cliente", "cliente", "192.168.50.20", "AA:BB:CC:DD:EE:01", true, true,
                        true, "orquestador", "", "", 1);
                Method attach = NexusOrchestratorScreen.class.getDeclaredMethod("attach", Device.class);
                attach.setAccessible(true);
                attach.invoke(view, device);
                root.applyCss();
                root.layout();

                CheckBox individual = (CheckBox) root.lookup(".nx-nexus-device-temporary-ipv6");
                assertNotNull(individual);
                assertFalse(individual.isSelected());
                assertFalse(individual.isDisabled());
                Field assignedGeneration = NexusOrchestratorScreen.class.getDeclaredField("assignedNetworkGeneration");
                assignedGeneration.setAccessible(true);
                assignedGeneration.setLong(view, 10);

                global.fire();
                assertTrue(individual.isSelected());
                assertTrue(individual.isDisabled());
                assertFalse(device.temporaryIpv6());
                assertEquals(-1, assignedGeneration.getLong(view));

                global.fire();
                assertFalse(individual.isSelected());
                assertFalse(individual.isDisabled());
                assignedGeneration.setLong(view, 20);
                individual.fire();
                assertTrue(device.temporaryIpv6());
                assertEquals(-1, assignedGeneration.getLong(view));
            } finally {
                view.close();
            }
            return null;
        });
    }

    @Test
    void editingDnsNameOrSlotInvalidatesThePreviouslyPreparedBatch() throws Exception {
        runFx(() -> {
            NexusOrchestratorScreen view = new NexusOrchestratorScreen(() -> {});
            view.close();
            Field generation = NexusOrchestratorScreen.class.getDeclaredField("assignedNetworkGeneration");
            generation.setAccessible(true);
            Field editorField = NexusOrchestratorScreen.class.getDeclaredField("dnsEditor");
            editorField.setAccessible(true);
            DnsEditor editor = (DnsEditor) editorField.get(view);
            generation.setLong(view, 11);
            editor.select(DnsPreset.values()[0]);
            assertEquals(-1, generation.getLong(view));
            generation.setLong(view, 12);
            editor.automatic().setSelected(true);
            assertEquals(-1, generation.getLong(view));

            Device device = new Device(902);
            device.update("client", "client", "192.168.50.20", "AA:BB:CC:DD:EE:02", true, true,
                    true, "orchestrator", "", "", 1);
            Method attach = NexusOrchestratorScreen.class.getDeclaredMethod("attach", Device.class);
            attach.setAccessible(true);
            attach.invoke(view, device);
            generation.setLong(view, 13);
            device.assignedNameProperty().set("renamed");
            assertEquals(-1, generation.getLong(view));

            Group group = new Group("Test", "192.168.50", 20, 21);
            group.slots().getFirst().occupancy(Slot.Occupancy.FREE_NO_EVIDENCE);
            generation.setLong(view, 14);
            assertTrue(group.assign(device, group.slots().getFirst()));
            assertEquals(-1, generation.getLong(view));
            return null;
        });
    }

    private static String visibleText(Node node) {
        StringBuilder text = new StringBuilder();
        if (node instanceof Label label) text.append(label.getText()).append('\n');
        if (node instanceof Parent parent)
            for (Node child: parent.getChildrenUnmodifiable()) text.append(visibleText(child));
        return text.toString();
    }

    private static <T> T runFx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get();
    }
}
