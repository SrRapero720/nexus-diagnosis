package com.nexus.diagnosis.ui.components;

import java.io.IOException;
import java.net.URL;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import javafx.fxml.FXMLLoader;
import javafx.scene.Node;
import javafx.scene.Parent;

// CARGA DISEÑO DECLARATIVO SIN REFLEXIÓN SOBRE CONTROLADORES NI CAMPOS DE LA APLICACIÓN.
public final class FxmlView {
    private final Parent root;
    private final Map<String, Object> nodes;

    public FxmlView(String resource) {
        URL location = Objects.requireNonNull(FxmlView.class.getResource(resource), "Missing FXML resource: " + resource);
        FXMLLoader loader = new FXMLLoader(location);
        try {
            root = loader.load();
        } catch (IOException exception) {
            throw new IllegalStateException("Cannot load FXML view: " + resource, exception);
        }
        nodes = new HashMap<>();
        loader.getNamespace().forEach((id, value) -> {
            if (value instanceof Node) nodes.put(id, value);
        });
    }

    @SuppressWarnings("unchecked")
    public <T extends Node> T node(String id) {
        Object value = nodes.get(id);
        if (!(value instanceof Node)) throw new IllegalArgumentException("Missing FXML node: " + id);
        return (T) value;
    }

    @SuppressWarnings("unchecked")
    public <T extends Parent> T root() {
        return (T) root;
    }
}
