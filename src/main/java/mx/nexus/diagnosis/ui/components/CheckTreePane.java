package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.Check;
import mx.nexus.diagnosis.data.CheckStatus;
import mx.nexus.diagnosis.data.State;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import javafx.beans.binding.Bindings;
import javafx.css.PseudoClass;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.AccessibleRole;
import javafx.scene.Group;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Pane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.scene.shape.LineTo;
import javafx.scene.shape.MoveTo;
import javafx.scene.shape.Path;
import javafx.scene.text.Font;
import javafx.scene.text.Text;

import static mx.nexus.diagnosis.ui.components.Components.*;

/**
 * Pestaña Árbol: dibuja de izquierda a derecha todas las pruebas bajo "Esta PC" con sus dependencias. Las fallas que
 * deshabilitan a otras se marcan como causa y un clic o Intro en un nodo pide abrir su tarjeta.
 */
public final class CheckTreePane {
    private static final PseudoClass TRAIL = PseudoClass.getPseudoClass("trail");
    private static final PseudoClass CAUSE = PseudoClass.getPseudoClass("cause");

    // GEOMETRIA: ALTO DE NODO, MARGEN, HUECO ENTRE HERMANOS Y ENTRE SECCIONES, CANAL DE ARISTAS Y SU TRAMO RECTO
    private static final double NODE_H = 46, PAD = 12, GAP = 8, SECTION_GAP = 22, CHANNEL = 36, STUB = 8;
    // ANCHO DE COLUMNA: EL TITULO MAS LARGO DE CADA PROFUNDIDAD MAS GLIFO Y RELLENO, ACOTADO
    private static final double ROOT_W = 100, MIN_W = 120, MAX_W = 190, CHROME_W = 48;
    private static final Font TITLE_FONT = Font.font("Segoe UI Semibold", 12);

    private final VBox card;
    private final Label subtitle;
    private final Pane canvas = new Pane();
    private final ScrollPane scroll = new ScrollPane();
    private final HBox root;
    private final Map<Check, Box> boxes = new EnumMap<>(Check.class);
    private final Map<Check, Path> edges = new EnumMap<>(Check.class);
    private final Consumer<Check> open;
    private Map<Check, CheckStatus> shown = Map.of();
    private Set<Check> shownCauses = Set.of();
    private Check hovered, focused, trailed;

    /** Construye el árbol completo una sola vez. open recibe la prueba que el usuario activa. */
    public CheckTreePane(final Consumer<Check> open) {
        this.open = open;
        final Check[] checks = Check.values();
        // COLUMNAS: LA PROFUNDIDAD 0 ES "ESTA PC" Y CADA PROFUNDIDAD TOMA EL ANCHO DE SU TITULO MAS LARGO
        final int[] depth = new int[checks.length];
        int deepest = 0;
        for (final Check check: checks) {
            depth[check.ordinal()] = check.parent() == null ? 1 : depth[check.parent().ordinal()] + 1;
            deepest = Math.max(deepest, depth[check.ordinal()]);
        }
        final double[] width = new double[deepest + 1], x = new double[deepest + 1];
        width[0] = ROOT_W;
        for (final Check check: checks) {
            final Text probe = new Text(check.label());
            probe.setFont(TITLE_FONT);
            final int column = depth[check.ordinal()];
            width[column] = Math.max(width[column], Math.ceil(probe.getLayoutBounds().getWidth() + CHROME_W));
        }
        x[0] = PAD;
        for (int column = 1; column <= deepest; column++) {
            width[column] = Math.clamp(width[column], MIN_W, MAX_W);
            x[column] = x[column - 1] + width[column - 1] + CHANNEL;
        }
        // FILAS POR CONTORNOS DE NIVEL, CORRIDAS PARA QUE LA MARCA "causa" DEL NODO MAS ALTO QUEPA ARRIBA
        final double[] y = new double[checks.length];
        final List<double[]> contour = stack(Check.roots(), SECTION_GAP, y);
        double top = Double.MAX_VALUE, bottom = 0;
        for (final double[] level: contour) top = Math.min(top, level[0]);
        final double rootY = Math.round((y[Check.roots().getFirst().ordinal()] + y[Check.roots().getLast().ordinal()]) / 2 + PAD - top);
        for (int i = 0; i < y.length; i++) {
            y[i] = Math.round(y[i] + PAD - top);
            bottom = Math.max(bottom, y[i] + NODE_H);
        }

        // ARISTAS DEBAJO DE LOS NODOS. LA DE PEOR ESTADO Y EL RASTRO DEL PUNTERO QUEDAN ENCIMA DE SUS VECINAS
        final Group lines = new Group();
        lines.setMouseTransparent(true);
        this.canvas.getChildren().add(lines);
        this.root = new HBox(8, icon(I_PC, 16, Tone.ACCENT), styled("Esta PC", "nx-tree-title"));
        this.root.setId("tree-root");
        this.root.getStyleClass().addAll("nx-tree-node", "nx-tree-root");
        this.root.setAlignment(Pos.CENTER_LEFT);
        this.root.setMouseTransparent(true);
        place(this.root, x[0], rootY, ROOT_W);
        for (final Check check: checks) {
            final int column = depth[check.ordinal()];
            final double parentRight = check.parent() == null ? x[0] + ROOT_W : x[column - 1] + width[column - 1];
            final double parentY = (check.parent() == null ? rootY : y[check.parent().ordinal()]) + NODE_H / 2;
            final double childY = y[check.ordinal()] + NODE_H / 2;
            // SPLINE LINEAL: TRAMO RECTO DESDE EL PADRE, DIAGONAL Y TRAMO RECTO HACIA EL HIJO
            final Path edge = new Path(new MoveTo(parentRight, parentY), new LineTo(parentRight + STUB, parentY),
                    new LineTo(x[column] - STUB, childY), new LineTo(x[column], childY));
            edge.setFill(null);
            edge.getStyleClass().add("nx-tree-edge");
            lines.getChildren().add(edge);
            this.edges.put(check, edge);
            final Box box = check.group() ? group(check) : box(check, x[column] + width[column], y[check.ordinal()]);
            place(box.node(), x[column], y[check.ordinal()], width[column]);
            this.boxes.put(check, box);
        }
        final double canvasW = x[deepest] + width[deepest] + PAD, canvasH = bottom + PAD;
        this.canvas.setMinSize(canvasW, canvasH);
        this.canvas.setPrefSize(canvasW, canvasH);
        this.canvas.setMaxSize(canvasW, canvasH);
        this.canvas.getStyleClass().add("nx-tree-canvas");

        // EL ARBOL SE DESPLAZA EN HORIZONTAL DENTRO DE SU TARJETA Y LA PAGINA NUNCA DESBORDA LA VENTANA
        this.scroll.setContent(this.canvas);
        this.scroll.setId("tree-scroll");
        this.scroll.getStyleClass().add("nx-inline-scroll");
        this.scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        this.scroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        this.scroll.setMinViewportHeight(canvasH);
        this.scroll.setPrefViewportHeight(canvasH);
        this.scroll.setMinWidth(0);
        this.scroll.setMaxWidth(Double.MAX_VALUE);
        // AL MOSTRAR LA PESTAÑA O CAMBIAR EL ANCHO, LA CAUSA VUELVE A QUEDAR A LA VISTA
        this.scroll.viewportBoundsProperty().addListener((observable, before, now) -> {
            if (before.getWidth() != now.getWidth()) center();
        });
        final FlowPane legend = new FlowPane(16, 6);
        legend.getStyleClass().add("nx-tree-legend");
        for (final State state: List.of(State.GOOD, State.AMBER, State.BAD, State.NEUTRAL, State.DISABLED)) {
            final HBox item = new HBox(6, icon(stateGlyph(state), 13, Tone.of(state)), styled(switch (state) {
                case GOOD -> "Correcto";
                case AMBER -> "Advertencia";
                case BAD -> "Falla";
                case NEUTRAL -> "Sin medir";
                case DISABLED -> "Deshabilitado";
            }, "nx-micro"));
            item.setAlignment(Pos.CENTER_LEFT);
            legend.getChildren().add(item);
        }
        final Label causeTag = styled("causa", "nx-tree-cause-tag");
        final HBox causeItem = new HBox(6, causeTag, styled("Falla que deshabilita a otras", "nx-micro"));
        causeItem.setAlignment(Pos.CENTER_LEFT);
        legend.getChildren().add(causeItem);
        this.subtitle = styled("Sin mediciones", "nx-sub");
        // EL ARBOL OCUPA TODO EL ANCHO INTERIOR DE LA TARJETA: SU PROPIO MARGEN YA SEPARA LOS NODOS DEL BORDE
        VBox.setMargin(this.scroll, new Insets(0, -19, -8, -19));
        this.card = info(card(new VBox(12, legend, this.scroll), I_SITEMAP, "Árbol de pruebas", this.subtitle, null),
                "Cada prueba depende de la que la precede. Si una falla, las que dependen de ella quedan en gris y la falla se "
                        + "marca como causa. Clic o Intro en un nodo abre su tarjeta en Red.");
        this.card.setId("tree-card");
        update(Check.resolve(Map.of()));
    }

    /** Tarjeta con la leyenda y el árbol desplazable en horizontal. */
    public VBox node() {
        return this.card;
    }

    /** Pinta la resolución vigente tocando solo los nodos y aristas cuyo estado cambió. */
    public void update(final Map<Check, CheckStatus> resolved) {
        final Set<Check> causes = CheckBoard.causes(resolved);
        if (resolved.equals(this.shown) && causes.equals(this.shownCauses)) return;
        int bad = 0, amber = 0, disabled = 0, measured = 0;
        for (final Check check: Check.values()) {
            final CheckStatus status = resolved.getOrDefault(check, CheckStatus.pending(check));
            final State state = status.state();
            final boolean cause = causes.contains(check);
            if (!check.group()) {
                if (state == State.BAD) bad++;
                else if (state == State.AMBER) amber++;
                else if (state == State.DISABLED) disabled++;
                if (status.measured() || status.blocked()) measured++;
            }
            if (status.equals(this.shown.get(check)) && cause == this.shownCauses.contains(check)) continue;
            // LA ARISTA ENTRANTE TOMA EL COLOR DEL HIJO: GRIS PUNTEADA SI ESTA DESHABILITADO
            final Path edge = this.edges.get(check);
            surface(edge, state);
            if (check != this.trailed && !onTrail(check)) edge.setViewOrder(order(state));
            if (check.group()) continue;
            final Box box = this.boxes.get(check);
            box.glyph().setText(stateGlyph(state));
            tint(box.glyph(), state);
            surface(box.node(), state);
            final String summary = status.summary().isBlank() ? "Sin medir" : status.summary();
            box.summary().setText(summary);
            box.node().pseudoClassStateChanged(CAUSE, cause);
            show(box.tag(), cause);
            tip(box.node(), check.label() + "\n" + summary + (cause ? "\nCausa de las pruebas en gris que dependen de ella" : "")
                    + (status.blocked() ? "\nClic o Intro para ir a la causa" : "\nClic o Intro para ir a su tarjeta"));
        }
        final List<String> parts = new ArrayList<>(3);
        if (bad > 0) parts.add(bad + (bad == 1 ? " falla" : " fallas"));
        if (amber > 0) parts.add(amber + (amber == 1 ? " advertencia" : " advertencias"));
        if (disabled > 0) parts.add(disabled + (disabled == 1 ? " deshabilitada" : " deshabilitadas"));
        this.subtitle.setText(!parts.isEmpty() ? String.join(" · ", parts) : measured > 0 ? "Sin fallas" : "Sin mediciones");
        this.shown = resolved;
        final boolean moved = !causes.equals(this.shownCauses);
        this.shownCauses = causes;
        if (moved) center();
    }

    // NODO DE PRUEBA CON GLIFO DE ESTADO, TITULO Y RESUMEN DE UNA LINEA, ENFOCABLE Y ACTIVABLE CON CLIC, INTRO O ESPACIO
    private Box box(final Check check, final double right, final double top) {
        final Label glyph = glyph(stateGlyph(State.NEUTRAL), 16);
        glyph.getStyleClass().add("nx-tree-glyph");
        glyph.setMinWidth(Region.USE_PREF_SIZE);
        final Label title = styled(check.label(), "nx-tree-title");
        final Label summary = styled("Sin medir", "nx-tree-sub");
        for (final Label line: List.of(title, summary)) {
            line.setMinWidth(0);
            line.setMaxWidth(Double.MAX_VALUE);
        }
        final VBox text = new VBox(1, title, summary);
        text.setMinWidth(0);
        text.setAlignment(Pos.CENTER_LEFT);
        HBox.setHgrow(text, Priority.ALWAYS);
        final HBox node = new HBox(8, glyph, text);
        node.setId("tree-node-" + check.id());
        node.getStyleClass().add("nx-tree-node");
        node.setAlignment(Pos.CENTER_LEFT);
        node.setFocusTraversable(true);
        node.setAccessibleRole(AccessibleRole.BUTTON);
        node.setOnMouseClicked(event -> this.open.accept(check));
        node.setOnKeyPressed(event -> {
            if (event.getCode() != KeyCode.ENTER && event.getCode() != KeyCode.SPACE) return;
            event.consume();
            this.open.accept(check);
        });
        // EL PUNTERO O EL FOCO RESALTAN EL CAMINO HASTA LA RAIZ
        node.setOnMouseEntered(event -> trail(check, this.focused));
        node.setOnMouseExited(event -> trail(null, this.focused));
        node.focusedProperty().addListener((observable, before, now) -> trail(this.hovered, now ? check : this.focused == check ? null : this.focused));
        // LA MARCA "causa" CUELGA DE LA ESQUINA SUPERIOR DERECHA DEL NODO
        final Label tag = styled("causa", "nx-tree-cause-tag");
        tag.setMouseTransparent(true);
        tag.setViewOrder(-1);
        tag.layoutXProperty().bind(Bindings.createDoubleBinding(() -> right - tag.getWidth() - 10, tag.widthProperty()));
        tag.setLayoutY(top - 8);
        show(tag, false);
        this.canvas.getChildren().add(tag);
        return new Box(node, glyph, summary, tag);
    }

    // UN GRUPO SOLO ORDENA PRUEBAS: ETIQUETA DE SECCION SIN CAJA, NI FOCO NI CLIC
    private Box group(final Check check) {
        final Label glyph = icon(I_SETTING, 14, Tone.MUTED);
        final Label title = styled(check.label().toUpperCase(), "nx-kicker");
        final HBox node = new HBox(8, glyph, title);
        node.setId("tree-node-" + check.id());
        node.getStyleClass().add("nx-tree-group");
        node.setAlignment(Pos.CENTER_LEFT);
        node.setMouseTransparent(true);
        return new Box(node, glyph, title, title);
    }

    private void place(final Region node, final double left, final double top, final double width) {
        node.setMinSize(width, NODE_H);
        node.setPrefSize(width, NODE_H);
        node.setMaxSize(width, NODE_H);
        node.relocate(left, top);
        this.canvas.getChildren().add(node);
    }

    // SI EL ARBOL NO CABE, LA PRIMERA CAUSA EN ORDEN DEL ARBOL SE CENTRA EN HORIZONTAL (A 560 px QUEDARIA FUERA DE VISTA)
    private void center() {
        final double viewport = this.scroll.getViewportBounds().getWidth(), range = this.canvas.getPrefWidth() - viewport;
        if (this.shownCauses.isEmpty() || viewport <= 0 || range <= 0) return;
        final Region node = this.boxes.get(this.shownCauses.iterator().next()).node();
        this.scroll.setHvalue(Math.clamp((node.getLayoutX() + node.getPrefWidth() / 2 - viewport / 2) / range, 0, 1));
    }

    // SOLO UN RASTRO A LA VEZ: EL DEL PUNTERO GANA AL DEL FOCO
    private void trail(final Check hover, final Check focus) {
        this.hovered = hover;
        this.focused = focus;
        final Check next = hover != null ? hover : focus;
        if (next == this.trailed) return;
        final Check previous = this.trailed;
        this.trailed = next;
        mark(previous);
        mark(next);
    }

    private void mark(final Check from) {
        if (from == null) return;
        final boolean on = from == this.trailed;
        this.root.pseudoClassStateChanged(TRAIL, on);
        for (Check step = from; step != null; step = step.parent()) {
            this.boxes.get(step).node().pseudoClassStateChanged(TRAIL, on);
            final Path edge = this.edges.get(step);
            edge.pseudoClassStateChanged(TRAIL, on);
            edge.setViewOrder(on ? -10 : order(this.shown.getOrDefault(step, CheckStatus.pending(step)).state()));
        }
    }

    private boolean onTrail(final Check check) {
        for (Check step = this.trailed; step != null; step = step.parent()) if (step == check) return true;
        return false;
    }

    // UTILITY

    // ORDEN DE DIBUJO DE UNA ARISTA: CUANTO PEOR SU ESTADO, MAS AL FRENTE (UN viewOrder MENOR SE DIBUJA ENCIMA)
    private static double order(final State state) {
        return -(state.severity(false) + 1);
    }

    // APILA HERMANOS DE ARRIBA ABAJO: CADA SUBARBOL BAJA LO JUSTO PARA NO TOCAR A LOS ANTERIORES EN NINGUN NIVEL COMPARTIDO,
    // ASI UNA RAMA CORTA SE ACOMODA JUNTO A LAS PROFUNDAS. DEVUELVE EL CONTORNO [ARRIBA, ABAJO] DE CADA NIVEL
    private static List<double[]> stack(final List<Check> siblings, final double gap, final double[] y) {
        final List<double[]> merged = new ArrayList<>();
        for (final Check sibling: siblings) {
            final List<double[]> contour = subtree(sibling, y);
            double shift = merged.isEmpty() ? 0 : Double.NEGATIVE_INFINITY;
            for (int level = 0; level < Math.min(merged.size(), contour.size()); level++)
                shift = Math.max(shift, merged.get(level)[1] + gap - contour.get(level)[0]);
            move(sibling, shift, y);
            for (int level = 0; level < contour.size(); level++) {
                final double top = contour.get(level)[0] + shift, bottom = contour.get(level)[1] + shift;
                if (level < merged.size()) merged.set(level, new double[]{Math.min(merged.get(level)[0], top), Math.max(merged.get(level)[1], bottom)});
                else merged.add(new double[]{top, bottom});
            }
        }
        return merged;
    }

    // SUBARBOL: SUS HIJOS APILADOS Y EL NODO CENTRADO ENTRE EL PRIMERO Y EL ULTIMO
    private static List<double[]> subtree(final Check check, final double[] y) {
        final List<Check> children = check.children();
        final List<double[]> below = stack(children, GAP, y);
        y[check.ordinal()] = children.isEmpty() ? 0 : (y[children.getFirst().ordinal()] + y[children.getLast().ordinal()]) / 2;
        final List<double[]> contour = new ArrayList<>(below.size() + 1);
        contour.add(new double[]{y[check.ordinal()], y[check.ordinal()] + NODE_H});
        contour.addAll(below);
        return contour;
    }

    private static void move(final Check check, final double shift, final double[] y) {
        y[check.ordinal()] += shift;
        for (final Check child: check.children()) move(child, shift, y);
    }

    // NODO DIBUJADO: CAJA, GLIFO DE ESTADO, RESUMEN Y MARCA DE CAUSA (EN LOS GRUPOS, LA ETIQUETA OCUPA AMBOS PAPELES)
    private record Box(HBox node, Label glyph, Label summary, Label tag) {}
}
