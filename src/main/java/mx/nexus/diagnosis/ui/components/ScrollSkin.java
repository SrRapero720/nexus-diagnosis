package mx.nexus.diagnosis.ui.components;

import javafx.scene.Node;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.skin.ScrollPaneSkin;

// SKIN DE TODOS LOS ScrollPane (VIA -fx-skin EN nexus.css): DIBUJA EL CONTENIDO SIN CACHE DE BITMAP EN EL VIEWPORT.
// CON LA CACHE, CADA TEXTO VIVO RE-RASTERIZABA EL VIEWPORT COMPLETO (Y EL DE SUS ScrollPane PADRE) A UNA TEXTURA.
public final class ScrollSkin extends ScrollPaneSkin {
    public ScrollSkin(ScrollPane control) {
        super(control);
        for (Node child: getChildren()) if (child.getStyleClass().contains("viewport")) child.setCache(false);
    }
}
