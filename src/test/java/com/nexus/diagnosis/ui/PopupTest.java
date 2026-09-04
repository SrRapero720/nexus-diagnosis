package com.nexus.diagnosis.ui;

import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.Test;

import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class PopupTest {
    @Test
    void asynchronousCloseKeepsTheTopDialogModalAndRestoresOriginalState() throws Exception {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) { }
        FutureTask<Void> task = new FutureTask<>(() -> {
            for (boolean topFirst: new boolean[]{true, false}) {
                Button opener = new Button("Open");
                StackPane frame = new StackPane(opener);
                Button disabled = new Button("Already disabled");
                disabled.setDisable(true);
                StackPane root = new StackPane(frame, disabled);
                Scene scene = new Scene(root, 800, 600);
                opener.requestFocus();
                int[] closed = {0};
                VBox first = new VBox(new Button("First"));
                Runnable closeFirst = Fluent.popup(root, first, 400, 300, () -> closed[0]++);
                Button focused = (Button) first.getChildren().getFirst();
                focused.requestFocus();
                VBox second = new VBox(new Button("Second"));
                Runnable closeSecond = Fluent.popup(root, second, 400, 300, () -> closed[0]++);
                assertTrue(frame.isDisabled());
                assertTrue(first.isDisabled());
                assertFalse(second.isDisabled());
                if (topFirst) {
                    closeSecond.run();
                    assertTrue(frame.isDisabled());
                    assertFalse(first.isDisabled());
                    assertSame(focused, scene.getFocusOwner());
                    closeFirst.run();
                } else {
                    closeFirst.run();
                    assertTrue(frame.isDisabled());
                    assertFalse(second.isDisabled());
                    closeSecond.run();
                }
                closeFirst.run();
                closeSecond.run();
                assertEquals(2, closed[0]);
                assertFalse(frame.isDisabled());
                assertTrue(disabled.isDisabled());
                assertSame(opener, scene.getFocusOwner());
                assertEquals(2, root.getChildren().size());
            }
            return null;
        });
        Platform.runLater(task);
        task.get(10, TimeUnit.SECONDS);
    }
}
