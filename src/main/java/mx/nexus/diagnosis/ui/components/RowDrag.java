package mx.nexus.diagnosis.ui.components;

import java.util.HashMap;
import java.util.Map;
import javafx.animation.Animation;
import javafx.animation.AnimationTimer;
import javafx.animation.TranslateTransition;
import javafx.event.EventHandler;
import javafx.geometry.Bounds;
import javafx.geometry.Point2D;
import javafx.scene.CacheHint;
import javafx.scene.Cursor;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.SnapshotParameters;
import javafx.scene.control.ScrollPane;
import javafx.scene.image.ImageView;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseButton;
import javafx.scene.layout.Pane;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.util.Duration;

// ARRASTRE MANUAL DE FILAS DE UN VBox POR SU ASA: FANTASMA AL 92 % CON BORDE DE ACENTO, LA FILA DE ORIGEN COMO HUECO QUE
// SE MUEVE EN VIVO, DESPLAZAMIENTO DE LA PAGINA EN LOS BORDES Y ESC PARA CANCELAR. EL ORDEN SOLO CAMBIA AL SOLTAR
final class RowDrag {
    // ZONA MUERTA DEL ASA, BANDA DE LOS BORDES QUE DESPLAZA LA PAGINA, SU PASO MAXIMO POR FOTOGRAMA Y LA OPACIDAD DEL FANTASMA
    private static final double DEAD_ZONE_PX = 3, EDGE_PX = 28, STEP_MAX_PX = 14, GHOST_OPACITY = 0.92;
    private static final Duration SHIFT = Duration.millis(110);

    private final VBox rows;
    private final Pane layer;
    private final Runnable moved, ended;
    private final Map<Node, TranslateTransition> shifts = new HashMap<>();
    // EL DESPLAZAMIENTO EN LOS BORDES SOLO CORRE MIENTRAS EL PUNTERO ESTA EN LA BANDA DURANTE UN ARRASTRE
    private final AnimationTimer scroller = new AnimationTimer() {
        @Override
        public void handle(long now) {
            RowDrag.this.scroll();
        }
    };
    private final EventHandler<KeyEvent> escape = event -> {
        if (event.getCode() != KeyCode.ESCAPE) return;
        event.consume();
        this.finish(false);
    };
    // ARRASTRE EN CURSO: FILA DE ORIGEN, FANTASMA, PAGINA QUE SE DESPLAZA Y POSICIONES
    private Region source;
    private Node ghost;
    private ScrollPane page;
    private Scene scene;
    private Cursor cursor;
    private double pressX, pressY, grab, sceneX, sceneY, speed;
    private int from, to;
    private boolean started;

    // layer ES EL PADRE DE rows: ALOJA EL FANTASMA SIN ADMINISTRARLO PARA QUE PINTE SOBRE LAS FILAS
    RowDrag(VBox rows, Pane layer, Runnable moved, Runnable ended) {
        this.rows = rows;
        this.layer = layer;
        this.moved = moved;
        this.ended = ended;
    }

    boolean active() {
        return this.started;
    }

    // EL ASA RECIBE TODO EL GESTO: JAVAFX ENTREGA ARRASTRE Y SOLTAR AL NODO PRESIONADO AUNQUE EL PUNTERO SALGA DE EL
    void attach(Node grip, Region row) {
        grip.setCursor(Cursor.OPEN_HAND);
        grip.setOnMousePressed(event -> {
            if (event.getButton() != MouseButton.PRIMARY || this.source != null) return;
            event.consume();
            this.source = row;
            this.pressX = event.getSceneX();
            this.pressY = event.getSceneY();
        });
        grip.setOnMouseDragged(event -> {
            if (this.source != row) return;
            event.consume();
            this.sceneX = event.getSceneX();
            this.sceneY = event.getSceneY();
            if (!this.started) {
                if (Math.hypot(this.sceneX - this.pressX, this.sceneY - this.pressY) < DEAD_ZONE_PX || !this.start()) return;
            }
            this.move();
        });
        grip.setOnMouseReleased(event -> {
            if (this.source != row) return;
            event.consume();
            if (this.started) this.finish(true);
            else this.source = null;
        });
    }

    private boolean start() {
        this.from = this.to = this.rows.getChildren().indexOf(this.source);
        if (this.from < 0 || this.source.getScene() == null) {
            this.source = null;
            return false;
        }
        this.started = true;
        SnapshotParameters parameters = new SnapshotParameters();
        parameters.setFill(Color.TRANSPARENT);
        StackPane frame = new StackPane(new ImageView(this.source.snapshot(parameters, null)));
        frame.getStyleClass().add("nx-dev-ghost");
        frame.setManaged(false);
        frame.setMouseTransparent(true);
        frame.setOpacity(GHOST_OPACITY);
        // SOLO SE TRASLADA: CACHEADO MIENTRAS DURA EL ARRASTRE
        frame.setCache(true);
        frame.setCacheHint(CacheHint.SPEED);
        frame.resize(this.source.getWidth(), this.source.getHeight());
        this.ghost = frame;
        this.layer.getChildren().add(frame);
        this.grab = this.source.sceneToLocal(this.pressX, this.pressY).getY();
        // LA FILA DE ORIGEN QUEDA COMO HUECO: SU FONDO EN ACENTO Y SU CONTENIDO INVISIBLE
        this.source.getStyleClass().add("nx-dev-slot");
        for (final Node child: this.source.getChildrenUnmodifiable()) child.setOpacity(0);
        this.scene = this.source.getScene();
        this.cursor = this.scene.getCursor();
        this.scene.setCursor(Cursor.CLOSED_HAND);
        this.scene.addEventFilter(KeyEvent.KEY_PRESSED, this.escape);
        this.page = null;
        for (Node step = this.layer.getParent(); step != null && this.page == null; step = step.getParent())
            if (step instanceof ScrollPane scroll) this.page = scroll;
        return true;
    }

    private void move() {
        if (this.ghost == null) return;
        Point2D local = this.layer.sceneToLocal(this.sceneX, this.sceneY);
        Bounds area = this.rows.getBoundsInParent();
        double height = this.source.getHeight();
        double top = Math.clamp(local.getY() - this.grab, area.getMinY() - height / 2, area.getMaxY() - height / 2);
        this.ghost.relocate(area.getMinX() + this.source.getLayoutX(), top);
        // HUECO EN VIVO: CUENTA LAS FILAS CUYA MITAD QUEDA SOBRE EL CENTRO DEL FANTASMA, MEDIDAS EN EL ORDEN SIN LA DE ORIGEN.
        // EL UMBRAL SIMETRICO (MITAD DE LA FILA MAS MEDIA FILA DE ORIGEN) NO OSCILA AL BAJAR NI AL SUBIR
        double center = top - area.getMinY() + height / 2, spacing = this.rows.getSpacing(), y = 0;
        int target = 0;
        for (final Node child: this.rows.getChildren()) {
            if (child == this.source) continue;
            double size = child.getLayoutBounds().getHeight();
            if (center > y + size / 2 + height / 2) target++;
            y += size + spacing;
        }
        if (target != this.to) {
            this.to = target;
            this.shift();
        }
        // EN LA BANDA DE UN BORDE DEL VIEWPORT LA PAGINA SE DESPLAZA MAS RAPIDO CUANTO MAS CERCA DEL BORDE
        this.speed = 0;
        if (this.page != null) {
            Bounds view = this.page.localToScene(this.page.getLayoutBounds());
            if (this.sceneY < view.getMinY() + EDGE_PX)
                this.speed = -STEP_MAX_PX * Math.min(1, (view.getMinY() + EDGE_PX - this.sceneY) / EDGE_PX);
            else if (this.sceneY > view.getMaxY() - EDGE_PX)
                this.speed = STEP_MAX_PX * Math.min(1, (this.sceneY - view.getMaxY() + EDGE_PX) / EDGE_PX);
        }
        if (this.speed != 0) this.scroller.start();
        else this.scroller.stop();
    }

    // LAS FILAS ENTRE EL ORIGEN Y EL HUECO SE APARTAN CON UNA TRASLACION CORTA Y EL ARBOL NO CAMBIA HASTA SOLTAR
    private void shift() {
        double height = this.source.getHeight(), spacing = this.rows.getSpacing(), y = 0, slot = -1;
        int index = 0;
        for (final Node child: this.rows.getChildren()) {
            if (child == this.source) continue;
            if (index++ == this.to) {
                slot = y;
                y += height + spacing;
            }
            this.animate(child, y - child.getLayoutY());
            y += child.getLayoutBounds().getHeight() + spacing;
        }
        this.animate(this.source, (slot < 0 ? y : slot) - this.source.getLayoutY());
    }

    private void animate(Node node, double y) {
        TranslateTransition motion = this.shifts.computeIfAbsent(node, key -> new TranslateTransition(SHIFT, key));
        if (motion.getToY() == y && (motion.getStatus() == Animation.Status.RUNNING || node.getTranslateY() == y)) return;
        motion.stop();
        motion.setToY(y);
        motion.playFromStart();
    }

    private void scroll() {
        if (this.page == null || this.ghost == null || this.speed == 0) {
            this.scroller.stop();
            return;
        }
        double range = this.page.getContent().getLayoutBounds().getHeight() - this.page.getViewportBounds().getHeight();
        double before = this.page.getVvalue();
        if (range <= 0) {
            this.scroller.stop();
            return;
        }
        this.page.setVvalue(Math.clamp(before + this.speed / range, this.page.getVmin(), this.page.getVmax()));
        if (this.page.getVvalue() == before) {
            this.scroller.stop();
            return;
        }
        this.page.layout();
        this.move();
    }

    // SOLTAR APLICA EL ORDEN UNA SOLA VEZ Y ESC LO DESCARTA. EN AMBOS CASOS LAS ACTUALIZACIONES RETENIDAS SE APLICAN DESPUES
    private void finish(boolean commit) {
        if (this.source == null) return;
        this.scroller.stop();
        for (final TranslateTransition motion: this.shifts.values()) motion.stop();
        this.shifts.clear();
        for (final Node child: this.rows.getChildren()) child.setTranslateY(0);
        this.layer.getChildren().remove(this.ghost);
        this.ghost = null;
        Region row = this.source;
        row.getStyleClass().remove("nx-dev-slot");
        for (final Node child: row.getChildrenUnmodifiable()) child.setOpacity(1);
        if (this.scene != null) {
            this.scene.removeEventFilter(KeyEvent.KEY_PRESSED, this.escape);
            this.scene.setCursor(this.cursor);
        }
        this.source = null;
        this.scene = null;
        this.page = null;
        this.started = false;
        if (commit && this.to != this.from) {
            this.rows.getChildren().remove(row);
            this.rows.getChildren().add(this.to, row);
            this.moved.run();
        }
        this.ended.run();
    }
}
