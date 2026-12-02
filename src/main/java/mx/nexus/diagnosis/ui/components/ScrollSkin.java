package mx.nexus.diagnosis.ui.components;

import javafx.scene.Node;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.skin.ScrollPaneSkin;

/** Skin de todos los ScrollPane que dibuja el contenido sin caché de bitmap en el viewport, para no re-rasterizarlo con cada texto vivo. */
public final class ScrollSkin extends ScrollPaneSkin {
    /** Crea el skin del panel. */
    public ScrollSkin(ScrollPane control) {
        super(control);
        for (Node child: getChildren()) if (child.getStyleClass().contains("viewport")) child.setCache(false);
    }
}
