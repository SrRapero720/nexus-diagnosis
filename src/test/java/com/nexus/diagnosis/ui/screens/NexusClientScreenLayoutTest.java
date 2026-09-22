package com.nexus.diagnosis.ui.screens;

import com.nexus.diagnosis.ui.screens.NexusClientScreen;

import java.lang.reflect.Field;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;

import javafx.application.Platform;
import javafx.geometry.Bounds;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

// VERIFICA QUE EL ESTADO COMPACTO DEL CLIENTE PERMANEZCA EN LA CABECERA FIJA.
class NexusClientScreenLayoutTest {

    @BeforeAll
    static void startFx() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {}
    }

    @Test
    void connectionSummaryLivesInHeaderAndNotInScrollableBody() throws Exception {
        runFx(() -> {
            NexusClientScreen view = new NexusClientScreen(() -> {});
            view.close();
            VBox page = (VBox) view.node();
            StackPane root = new StackPane(page);
            new Scene(root, 1000, 700);
            root.applyCss();
            root.layout();

            GridPane header = (GridPane) page.getChildren().getFirst();
            ScrollPane scroll = (ScrollPane) page.getChildren().getLast();
            assertNotNull(header.lookup("#nexus-client-service"));
            assertTrue(visibleText(header).contains("Buscando orquestador"));
            assertFalse(visibleText(scroll).contains("Estado de conexión"));
            assertFalse(visibleText(scroll).contains("Buscando orquestador"));
            return null;
        });
    }

    @Test
    void compactHeaderContainsALongConnectionStateAtNarrowWidth() throws Exception {
        runFx(() -> {
            NexusClientScreen view = new NexusClientScreen(() -> {});
            view.close();
            Field field = NexusClientScreen.class.getDeclaredField("connection");
            field.setAccessible(true);
            Label connection = (Label) field.get(view);
            connection.setText("Conectado · ORQUESTADOR-DE-DIAGNÓSTICO-CON-UN-NOMBRE-MUY-LARGO");

            VBox page = (VBox) view.node();
            StackPane root = new StackPane(page);
            Scene scene = new Scene(root, 560, 700);
            root.applyCss();
            root.layout();

            GridPane header = (GridPane) page.getChildren().getFirst();
            Node service = header.lookup("#nexus-client-service");
            Label title = (Label) header.lookup(".nx-toolbar-title");
            Label serviceName = (Label) header.lookup(".nx-kicker");
            Bounds serviceBounds = service.localToScene(service.getBoundsInLocal());
            assertFalse(title.isVisible());
            assertFalse(serviceName.isVisible());
            assertTrue(serviceBounds.getMinX() >= 0);
            assertTrue(serviceBounds.getMaxX() <= scene.getWidth());
            assertTrue(connection.getWidth() <= service.getLayoutBounds().getWidth());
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
