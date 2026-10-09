package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.backend.DeviceKind;
import mx.nexus.diagnosis.report.State;
import java.io.InputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javafx.animation.PauseTransition;
import javafx.beans.binding.Bindings;
import javafx.beans.value.ChangeListener;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.*;
import javafx.scene.Node;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;
import javafx.util.Duration;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

// FÁBRICA DE COMPONENTES NEXUS CON PALETA FLUENT E ICONOS FONT AWESOME.
// FUENTE ÚNICA DE LOS COLORES, PUBLICADOS COMO CONSTANTES Y TOKENS CSS.
public final class Components {
    private static final Marker IT = MarkerManager.getMarker(Components.class.getSimpleName());
    private static final Object POPUPS = new Object();
    private static final Object DISMISS = new Object();


    // TIPOGRAFIAS: TEXTO DEL SISTEMA E ICONOS FONT AWESOME SOLID EMPAQUETADOS
    public static final String MONO_FONT = "Consolas";
    public static final String ICON_FONT = iconFamily("/fonts/fa-solid-900.ttf");
    public static final String BRAND_FONT = iconFamily("/fonts/fa-brands-400.ttf");

    // ESCALA TIPOGRAFICA (ARGUMENTOS Java DE TAMANO): LOS MISMOS NUMEROS VIVEN EN LAS CLASES nx-* DE nexus.css
    public static final double SCALE_VALUE = 15;   // VALORES PRINCIPALES: NOMBRES, IPs, UNIDADES
    public static final double SCALE_LABEL = 13.5;   // VALORES SECUNDARIOS Y ETIQUETAS
    public static final double SCALE_TAG = 12.5;     // TAGS, PIES DE ESTADISTICA Y PILDORAS DE TEXTO
    public static final double SCALE_MICRO = 11.5; // NOTAS DIMINUTAS (LECTURA CENTRAL DEL VELOCIMETRO, SUBTEXTO MONO)

    // ===================== PALETA (FUENTE UNICA) =====================
    // BASE
    public static final String BG = "#202020";
    public static final String SURFACE = "#262626";
    public static final String CARD = "#2b2b2b";
    public static final String TEXT = "#ffffff";
    // RAMPA NEUTRA
    public static final String N300 = "rgba(255,255,255,0.85)";
    public static final String N400 = "rgba(255,255,255,0.65)";
    public static final String N500 = "rgba(255,255,255,0.50)";
    public static final String N600 = N500;
    public static final String N700 = "rgba(255,255,255,0.12)";
    public static final String N800 = "rgba(255,255,255,0.07)";
    public static final String N900 = "#1c1c1c";
    // ACENTO MORADO NEXUS: BASE, HOVER, PRESIONADO Y PRIMER PLANO
    public static final String ACCENT = "#8C5DC4";
    public static final String ACCENT_200 = "#C8A6EE";
    public static final String ACCENT_300 = ACCENT_200;
    public static final String ACCENT_400 = "#976BCE";
    public static final String ACCENT_600 = "#7E4FB5";
    public static final String ACCENT_800 = "rgba(140,93,196,0.30)";
    public static final String ACCENT_900 = "rgba(140,93,196,0.16)";
    // SEMANTICOS FUERA DE LA RAMPA
    public static final String GREEN = "#86D996";
    public static final String AMBER = "#F4D35E";
    public static final String RED = "#FF99A4";
    public static final String GOOD_SURFACE = "rgba(91,166,107,0.12)";
    public static final String WARN_SURFACE = "rgba(224,180,0,0.10)";
    public static final String BAD_SURFACE = "rgba(196,43,28,0.12)";
    public static final String GOOD_BORDER = "rgba(91,166,107,0.25)";
    public static final String WARN_BORDER = "rgba(224,180,0,0.22)";
    public static final String BAD_BORDER = "rgba(196,43,28,0.28)";
    public static final String INFO_FG = "#7CC0E0";
    public static final String SUCCESS = "#5BA66B";
    public static final String WARNING = "#E0B400";
    public static final String DANGER = "#C42B1C";
    public static final String INFO = "#3A8EBA";
    public static final String SIDE = "#1a1a1a";
    public static final String CARD_HOVER = "#323232";
    public static final String FILL = "rgba(255,255,255,0.06)";
    public static final String FILL_STRONG = "rgba(255,255,255,0.10)";
    public static final String INK = TEXT;

    // COLORES PRECALCULADOS PARA CANVAS (LatencyChart, SpeedGauge): EVITAN REPARSEAR HEX POR FOTOGRAMA
    public static final Color C_ACCENT = Color.web(ACCENT);
    public static final Color C_ACCENT_200 = Color.web(ACCENT_200);
    public static final Color C_ACCENT_300 = Color.web(ACCENT_300);
    public static final Color C_ACCENT_600 = Color.web(ACCENT_600);
    public static final Color C_GREEN = Color.web(GREEN);
    public static final Color C_AMBER = Color.web(AMBER);
    public static final Color C_RED = Color.web(RED);
    public static final Color C_INFO = Color.web(INFO_FG);
    public static final Color C_N500 = Color.web(N500);
    public static final Color C_N800 = Color.web(N800);
    public static final Color C_SURFACE = Color.web(SURFACE);
    public static final Color C_INFO_BASE = Color.web(INFO);

    // GLIFOS DE FONT AWESOME FREE 5.15.3 SOLID (SIL OFL); LA MISMA FAMILIA VISUAL DE NEXUS
    public static final String I_SETTING = "\uF013", I_REFRESH = "\uF2F1", I_GLOBE = "\uF0AC",
            I_NETWORK = "\uF6FF", I_CITY = "\uF64F",
            I_UNLOCK = "\uF09C", I_SHIELD = "\uF3ED", I_HEART = "\uF21E", I_ROUTE = "\uF4D7",
            I_SPEED = "\uF3FD", I_CHECK_C = "\uF058", I_X_C = "\uF057", I_WARN = "\uF071",
            I_CERT = "\uF0A3", I_UP = "\uF062", I_DOWN = "\uF063", I_DEVICES = "\uF6FF",
            I_LAPTOP = "\uF109", I_PHONE = "\uF3CD", I_PC = "\uF108", I_TV = "\uF26C",
            I_PRINT = "\uF02F", I_CONSOLE = "\uF11B", I_SPEAKER = "\uF028", I_BULB = "\uF0EB",
            I_VIDEO = "\uF03D", I_HDD = "\uF0A0", I_BACK = "\uF060", I_WATCH = "\uF2F2",
            I_ADD = "\uF067", I_DELETE = "\uF2ED", I_CHECK = "\uF00C", I_STREAM = "\uF550",
            I_EDIT = "\uF044", I_SCAN = "\uF002", I_POWER = "\uF011", I_PORTS = "\uF796";

    public static final String I_MORE = "\uF141", I_EYE = "\uF06E", I_EYE_SLASH = "\uF070", I_TABLET = "\uF3FA";
    public static final String I_WIFI = "\uF1EB", I_BLUETOOTH = "\uF293";
    public static final String I_SAVE = "\uF0C7";

    private Components() {}

    private static String iconFamily(String resource) {
        try (InputStream in = Components.class.getResourceAsStream(resource)) {
            if (in == null) throw new IOException("recurso ausente");
            Font loaded = Font.loadFont(in, 16);
            if (loaded == null) throw new IOException("JavaFX rechazo la fuente");
            return loaded.getFamily();
        } catch (IOException | RuntimeException e) {
            LOGGER.error(IT, "No se pudo cargar la fuente de iconos obligatoria {}", resource, e);
            throw new IllegalStateException("No se pudo cargar la fuente de iconos", e);
        }
    }

    // COLORES BUSCABLES -nx-* PARA LA HOJA DE PALETA QUE SE APLICA A CADA ESCENA
    private static final String TOKENS = buildTokens();

    public static String tokens() {
        return TOKENS;
    }

    private static String buildTokens() {
        StringBuilder b = new StringBuilder(720);
        tok(b, "bg", BG);
        tok(b, "text", TEXT);
        tok(b, "ink", INK);
        tok(b, "accent", ACCENT);
        tok(b, "accent-border", ACCENT_800);
        tok(b, "accent-surface", ACCENT_900);
        tok(b, "good-surface", GOOD_SURFACE);
        tok(b, "warn-surface", WARN_SURFACE);
        tok(b, "bad-surface", BAD_SURFACE);
        tok(b, "good-border", GOOD_BORDER);
        tok(b, "warn-border", WARN_BORDER);
        tok(b, "bad-border", BAD_BORDER);
        tok(b, "bg-side", SIDE);
        tok(b, "bg-card", CARD);
        tok(b, "bg-cardh", CARD_HOVER);
        tok(b, "bg-modal", SURFACE);
        tok(b, "bg-inset", N900);
        tok(b, "text-muted", N400);
        tok(b, "text-subtle", N500);
        tok(b, "border", N800);
        tok(b, "border-strong", N700);
        tok(b, "connector", N600);
        tok(b, "fill", FILL);
        tok(b, "fill-strong", FILL_STRONG);
        tok(b, "accent-hi", ACCENT_400);
        tok(b, "accent-lo", ACCENT_600);
        tok(b, "accent-fg", ACCENT_300);
        tok(b, "accent-text", ACCENT_200);
        tok(b, "success", SUCCESS);
        tok(b, "success-fg", GREEN);
        tok(b, "warning", WARNING);
        tok(b, "warning-fg", AMBER);
        tok(b, "danger", DANGER);
        tok(b, "danger-fg", RED);
        tok(b, "info", INFO);
        tok(b, "info-fg", INFO_FG);
        return b.toString();
    }

    private static void tok(StringBuilder b, String name, String hex) {
        b.append("-nx-").append(name).append(": ").append(hex).append("; ");
    }

    // GLIFO SIN COLOR INLINE: EL TONO LO FIJA UNA CLASE CSS DE ESTADO (PILDORAS CONMUTABLES)
    public static Label glyph(String glyph, double size) {
        Label l = new Label(glyph);
        l.setFont(Font.font(I_BLUETOOTH.equals(glyph) ? BRAND_FONT : ICON_FONT, size));
        l.getStyleClass().add("nx-glyph");
        if (I_BLUETOOTH.equals(glyph)) l.getStyleClass().add("nx-brand-glyph");
        l.setStyle("-fx-font-size: " + size + "px;");
        return l;
    }

    // ICONO NEXUS CON TAMANO Y COLOR INLINE
    public static Label icon(String glyph, double size, String color) {
        Label l = glyph(glyph, size);
        l.setStyle(l.getStyle() + "-fx-text-fill: " + color + ";");
        return l;
    }

    // BOTONES: TEXTO, ICONO Y BADGE COMPARTEN ESTILO Y ACCESIBILIDAD.
    public static Button button(String text, String glyph, boolean accent) {
        return button(text, glyph == null ? null : glyph(glyph, 18), null, accent);
    }

    public static Button button(String text, Node graphic, Label badge, boolean accent) {
        Button button = new Button(text);
        button.getStyleClass().add("nx-btn");
        if (accent) button.getStyleClass().add("nx-btn-accent");
        if (badge == null) button.setGraphic(graphic);
        else {
            HBox content = new HBox(8);
            content.setAlignment(Pos.CENTER);
            if (graphic != null) content.getChildren().add(graphic);
            Label title = styled(text, "nx-button-text");
            title.textProperty().bind(button.textProperty());
            title.managedProperty().bind(title.textProperty().isNotEmpty());
            title.visibleProperty().bind(title.managedProperty());
            content.getChildren().add(title);
            content.getChildren().add(badge);
            button.setGraphic(content);
            button.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        }
        if ((text == null || text.isBlank()) && graphic != null && badge == null) {
            button.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
            button.getStyleClass().add("nx-btn-icon");
        }
        return button;
    }

    public static Button textButton(String text, Runnable action) {
        Button button = button(text, null, false);
        button.setOnAction(event -> action.run());
        return button;
    }

    public static Button iconButton(String glyph, String hint, Runnable action) {
        Label graphic = glyph(glyph, 20);
        graphic.setMinSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        return iconButton(graphic, hint, action);
    }

    public static Button iconButton(Node graphic, String hint, Runnable action) {
        Button button = button("", graphic, null, false);
        button.setAccessibleText(hint);
        button.setTooltip(tooltip(hint));
        button.setOnAction(event -> action.run());
        return button;
    }

    public static ToggleButton iconToggleButton(String glyph, String hint) {
        ToggleButton button = new ToggleButton();
        button.setGraphic(glyph(glyph, 20));
        button.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        button.getStyleClass().addAll("nx-btn", "nx-btn-icon");
        button.setAccessibleText(hint);
        button.setTooltip(tooltip(hint));
        return button;
    }

    public static Tooltip tooltip() {
        return tooltip("");
    }

    public static Tooltip tooltip(String text) {
        Tooltip tooltip = new Tooltip(text == null ? "" : text);
        tooltip.setShowDelay(Duration.seconds(1));
        tooltip.setWrapText(true);
        tooltip.setMinWidth(0);
        tooltip.setMaxWidth(520);
        return tooltip;
    }

    public static ImageView nexusLogo() {
        return new ImageView(new Image(Components.class.getResource("/ui/icon.png").toExternalForm(), 28, 28, true, true));
    }

    public static HBox toolbar(Node leading, Node... options) {
        FxmlView view = new FxmlView("/ui/components/toolbar.fxml");
        view.<HBox>node("actions").getChildren().setAll(options);
        HBox bar = view.root();
        bar.getChildren().addFirst(leading);
        return bar;
    }

    // CABECERA DE TRES COLUMNAS: EN COMPACTO EL ESTADO USA EL ESPACIO ENTRE LOGO Y ACCIONES.
    public static void responsiveHeader(GridPane header, Node... compactHidden) {
        ChangeListener<Number> resize = (property, before, width) -> {
            boolean compact = width.doubleValue() < 760;
            for (Node node: compactHidden) {
                node.setVisible(!compact);
                node.setManaged(!compact);
            }
            for (int index = 0; index < header.getColumnConstraints().size(); index++) {
                ColumnConstraints column = header.getColumnConstraints().get(index);
                boolean edge = compact && index != 1;
                column.setPercentWidth(compact ? -1 : 100.0 / 3);
                column.setMinWidth(edge ? Region.USE_PREF_SIZE : 0);
                column.setMaxWidth(edge ? Region.USE_PREF_SIZE : Double.MAX_VALUE);
                column.setHgrow(edge ? Priority.NEVER : Priority.ALWAYS);
            }
        };
        header.widthProperty().addListener(resize);
        resize.changed(header.widthProperty(), 0, header.getWidth());
    }

    public static VBox dialogPanel(String glyph, String title, String subtitle, Region body, Button... buttons) {
        FxmlView view = new FxmlView("/ui/components/dialog.fxml");
        view.<StackPane>node("icon").getChildren().add(icon(glyph, 24, ACCENT_300));
        view.<Label>node("title").setText(title);
        Label detail = view.node("subtitle");
        detail.setText(subtitle);
        detail.setVisible(subtitle != null && !subtitle.isBlank());
        detail.setManaged(detail.isVisible());
        body.setMinSize(0, 0);
        view.<StackPane>node("body").getChildren().add(body);
        view.<HBox>node("actions").getChildren().setAll(buttons);
        return view.root();
    }

    public static Runnable message(StackPane owner, String glyph, State state, String title, String message) {
        Label description = styled(message, "nx-body");
        description.setWrapText(true);
        description.setMaxWidth(Double.MAX_VALUE);
        ScrollPane content = new ScrollPane(description);
        content.setFitToWidth(true);
        content.getStyleClass().add("nx-edge-scroll");
        Button accept = button("Aceptar", null, false);
        VBox panel = dialogPanel(glyph, title, null, content, accept);
        panel.setId("message-popup");
        boxState(panel, state);
        Runnable dismiss = popup(owner, panel, 600, 280, () -> {});
        accept.setOnAction(event -> dismiss.run());
        accept.requestFocus();
        return dismiss;
    }

    public static Region sectionDivider() {
        Region divider = new Region();
        divider.getStyleClass().add("nx-section-divider");
        divider.setMouseTransparent(true);
        return divider;
    }

    // SOLO LA ULTIMA CAPA RECIBE ENTRADA; UN RESULTADO ASINCRONO PUEDE CERRAR UNA CAPA ANTERIOR.
    public static Runnable popup(StackPane owner, Region panel, double width, double height, Runnable onClose) {
        Node focused = owner.getScene() == null ? null : owner.getScene().getFocusOwner();
        PopupState state = (PopupState) owner.getProperties().computeIfAbsent(POPUPS, key -> {
            Map<Node, Boolean> disabled = new LinkedHashMap<>();
            for (Node child: owner.getChildren()) {
                disabled.put(child, child.isDisable());
                child.setDisable(true);
            }
            return new PopupState(disabled, new ArrayList<>(), focused);
        });
        if (!state.layers().isEmpty()) state.layers().getLast().setDisable(true);
        panel.setMinSize(0, 0);
        panel.setPrefSize(width, height);
        panel.maxWidthProperty().bind(Bindings.min(width, Bindings.max(0, owner.widthProperty().subtract(40))));
        panel.maxHeightProperty().bind(Bindings.min(height, Bindings.max(0, owner.heightProperty().subtract(40))));
        StackPane overlay = new StackPane(panel);
        overlay.getStyleClass().add("nx-overlay");
        overlay.setPadding(new Insets(20));
        overlay.setFocusTraversable(true);
        state.layers().add(overlay);
        Runnable dismiss = () -> {
            if (!owner.getChildren().remove(overlay)) return;
            boolean top = state.layers().getLast() == overlay;
            state.layers().remove(overlay);
            overlay.getProperties().remove(DISMISS);
            if (state.layers().isEmpty()) {
                state.disabled().forEach(Node::setDisable);
                owner.getProperties().remove(POPUPS);
                if (state.focus() != null && state.focus().getScene() == owner.getScene()) state.focus().requestFocus();
            } else if (top) {
                StackPane previous = state.layers().getLast();
                previous.setDisable(false);
                if (focused != null && !focused.isDisabled() && focused.getScene() == owner.getScene())
                    focused.requestFocus();
                else previous.requestFocus();
            }
            panel.maxWidthProperty().unbind();
            panel.maxHeightProperty().unbind();
            onClose.run();
        };
        overlay.setOnMouseClicked(event -> {
            if (event.getTarget() == overlay) dismiss.run();
        });
        overlay.setOnKeyPressed(event -> {
            if (event.getCode() == KeyCode.ESCAPE) {
                dismiss.run();
                event.consume();
            }
        });
        overlay.getProperties().put(DISMISS, dismiss);
        owner.getChildren().add(overlay);
        overlay.requestFocus();
        return dismiss;
    }

    public static void dismissPopups(StackPane owner) {
        PopupState state = (PopupState) owner.getProperties().get(POPUPS);
        if (state == null) return;
        for (StackPane layer: List.copyOf(state.layers()).reversed()) {
            Runnable dismiss = (Runnable) layer.getProperties().get(DISMISS);
            if (dismiss != null) dismiss.run();
        }
    }

    // CHIP CUADRADO 40x40 DEL ENCABEZADO DE TARJETA
    public static StackPane iconChip(String glyph) {
        StackPane chip = new StackPane(icon(glyph, 24, ACCENT_300));
        chip.getStyleClass().add("nx-icon-chip");
        return chip;
    }

    // ETIQUETA CON CLASE DE ESTILO
    public static Label styled(String text, String styleClass) {
        Label l = new Label(text);
        l.getStyleClass().add(styleClass);
        return l;
    }

    // ETIQUETA MONOESPACIADA (IPs, MAC)
    public static Label mono(String text, double size, String color) {
        Label l = new Label(text);
        l.setStyle("-fx-font-family: '" + MONO_FONT + "'; -fx-font-size: " + size + "px; -fx-text-fill: " + color + ";");
        return l;
    }

    // VALOR MONOESPACIADO SELECCIONABLE (IPs, MAC): TextField DE SOLO LECTURA CON ASPECTO DE ETIQUETA
    public static TextField selectableValue(String text, double size, String color) {
        TextField t = new TextField(text);
        t.setEditable(false);
        t.getStyleClass().add("nx-value-field");
        t.setStyle("-fx-font-family: '" + MONO_FONT + "'; -fx-font-size: " + size + "px; -fx-text-fill: " + color + ";");
        t.setPrefColumnCount(Math.max(1, text.length()));
        return t;
    }

    // CELDA MONOESPACIADA COPIABLE PARA TABLAS: CLIC COPIA AL PORTAPAPELES Y PARPADEA "Copiado"
    public static Label copyCell(String text, double size, String color) {
        return copyCell(text, text, size, color);
    }

    // PERMITE MOSTRAR CONTEXTO JUNTO AL VALOR SIN CONTAMINAR EL TEXTO QUE SE COPIA.
    public static Label copyCell(String text, String copyText, double size, String color) {
        Label l = mono(text, size, color);
        l.getStyleClass().addAll("nx-clickable", "nx-copy");
        l.setFocusTraversable(true);
        l.setAccessibleText("Copiar " + copyText);
        Tooltip.install(l, tooltip("Clic o Intro para copiar"));
        Runnable copy = () -> {
            ClipboardContent cc = new ClipboardContent();
            cc.putString(copyText);
            Clipboard.getSystemClipboard().setContent(cc);
            l.setText("Copiado");
            PauseTransition restore = new PauseTransition(Duration.seconds(1));
            restore.setOnFinished(ev -> l.setText(text));
            restore.play();
        };
        l.setOnMouseClicked(e -> copy.run());
        l.setOnKeyPressed(e -> {
            if (e.getCode() != KeyCode.ENTER && e.getCode() != KeyCode.SPACE) return;
            e.consume();
            copy.run();
        });
        return l;
    }

    // TAG PILDORA
    public static Label tag(String text, String variant) {
        Label l = new Label(text);
        l.getStyleClass().addAll("nx-tag", variant);
        return l;
    }

    // BADGE: PILDORA PEQUEÑA CON BORDE AMBAR (CGNAT, NAT DE OPERADOR, ETC.)
    public static Label badge(String text) {
        Label l = new Label(text);
        l.getStyleClass().add("nx-badge");
        return l;
    }

    // CREA UNA INSIGNIA CON EL TONO SEMÁNTICO INDICADO; AMBER USA EL ESTILO PREDETERMINADO.
    public static Label badge(String text, BadgeVariant variant) {
        Label l = badge(text);
        if (variant != null && variant != BadgeVariant.AMBER) {
            l.getStyleClass().add(variant.styleClass);
        }
        return l;
    }

    // ICONO SEGUN EL TIPO DE DISPOSITIVO DETECTADO POR LA HEURISTICA DeviceKind
    public static String glyphFor(DeviceKind kind) {
        return switch (kind) {
            case ROUTER -> I_NETWORK;
            case LAPTOP -> I_LAPTOP;
            case DESKTOP -> I_PC;
            case PHONE -> I_PHONE;
            case ANDROID -> I_TABLET;
            case WATCH -> I_WATCH;
            case TV -> I_TV;
            case PRINTER -> I_PRINT;
            case CONSOLE -> I_CONSOLE;
            case SPEAKER -> I_SPEAKER;
            case IOT -> I_BULB;
            case NAS -> I_HDD;
            case CAMERA -> I_VIDEO;
            case GENERIC -> I_DEVICES;
        };
    }

    // TARJETA CON HIJOS APILADOS
    public static VBox card(double spacing, Node... children) {
        VBox v = new VBox(spacing, children);
        v.getStyleClass().add("nx-card");
        v.setMinWidth(0);
        return v;
    }

    // ESPACIADOR ELASTICO HORIZONTAL
    public static Region horizontalSpacer() {
        Region r = new Region();
        HBox.setHgrow(r, Priority.ALWAYS);
        return r;
    }

    // SCROLL HORIZONTAL LOCAL PARA TABLAS ANCHAS: EVITA QUE UNA COLUMNA FIJA ENSANCHE TODO EL DASHBOARD
    public static ScrollPane tableScroll(Node content) {
        ScrollPane scroll = new ScrollPane(content);
        scroll.setMinWidth(0);
        scroll.setMaxWidth(Double.MAX_VALUE);
        scroll.setFitToWidth(true);
        scroll.setFitToHeight(true);
        scroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        scroll.getStyleClass().add("nx-inline-scroll");
        if (content instanceof Region region) region.setMaxWidth(Double.MAX_VALUE);
        return scroll;
    }

    // ===================== INFRAESTRUCTURA COMPARTIDA DE VISTAS =====================

    public static String stateGlyph(State s) {
        return switch (s) {
            case GOOD -> I_CHECK_C;
            case BAD -> I_X_C;
            case AMBER -> I_WARN;
            case NEUTRAL -> I_MORE;
        };
    }

    public static String stateClass(State s) {
        return switch (s) {
            case GOOD -> "nx-good";
            case BAD -> "nx-bad";
            case AMBER -> "nx-warn";
            case NEUTRAL -> "nx-neutral";
        };
    }

    public static String stateSurfaceClass(State state) {
        return switch (state) {
            case GOOD -> "nx-state-good";
            case BAD -> "nx-state-bad";
            case AMBER -> "nx-state-warn";
            case NEUTRAL -> "nx-state-neutral";
        };
    }

    public static void boxState(Region box, State state) {
        box.getStyleClass().removeAll("nx-box-good", "nx-box-warn", "nx-box-bad", "nx-box-neutral");
        box.getStyleClass().add(switch (state) {
            case GOOD -> "nx-box-good";
            case BAD -> "nx-box-bad";
            case AMBER -> "nx-box-warn";
            case NEUTRAL -> "nx-box-neutral";
        });
    }

    public static void badgeState(Region badge, State state) {
        if (!badge.getStyleClass().contains("nx-state-badge")) badge.getStyleClass().add("nx-state-badge");
        badge.getStyleClass().removeAll("nx-state-good", "nx-state-warn", "nx-state-bad", "nx-state-neutral");
        badge.getStyleClass().add(stateSurfaceClass(state));
        if (badge instanceof Label label) {
            label.getStyleClass().removeAll("nx-good", "nx-warn", "nx-bad", "nx-neutral");
            label.getStyleClass().add(stateClass(state));
        }
    }

    public static Label statusIcon(State state, String message) {
        Label icon = glyph(stateGlyph(state), 18);
        icon.getStyleClass().addAll("nx-status-glyph", stateClass(state), stateSurfaceClass(state));
        Tooltip.install(icon, tooltip(message));
        icon.setAccessibleText(message);
        return icon;
    }

    public static VerdictRow verdictRow() {
        Label g = glyph(stateGlyph(State.NEUTRAL), 18);
        Label v = styled("—", "nx-verdict-val");
        HBox box = new HBox(6, g, v);
        box.setAlignment(Pos.CENTER_LEFT);
        box.setMaxWidth(Region.USE_PREF_SIZE);
        box.getStyleClass().add("nx-state-badge");
        StatePill p = new StatePill(box, g, g, v);
        p.set(State.NEUTRAL, "Sin medir");
        return new VerdictRow(p, v);
    }

    // FIJA TEXTO + ESTADO (COLOR/GLIFO) + TOOLTIP DE UNA LINEA DE VEREDICTO EN UNA SOLA LLAMADA
    public static void updateVerdict(VerdictRow ln, State st, String text, String tip) {
        ln.value().setText(text);
        ln.pill().set(st, tip);
    }

    // ETIQUETA CON TAMANO Y COLOR INLINE
    public static Label colored(String text, double size, String color) {
        Label l = new Label(text);
        l.setStyle("-fx-font-size: " + size + "px; -fx-text-fill: " + color + ";");
        return l;
    }

    // LINEA TENUE DE MARCADOR MIENTRAS AUN NO HAY DATOS REALES
    public static Label hint(String text) {
        Label l = colored(text, SCALE_LABEL, N500);
        l.setPadding(new Insets(10, 0, 10, 2));
        return l;
    }

    // ENCABEZADO DE TARJETA CON SUBTITULO MUTABLE Y ACCESORIO OPCIONAL
    public static HBox cardHeader(String glyph, String title, Label subtitle, Node trailing) {
        FxmlView view = new FxmlView("/ui/components/card-header.fxml");
        view.<StackPane>node("icon").getChildren().add(icon(glyph, 24, ACCENT_300));
        view.<Label>node("title").setText(title);
        if (subtitle != null) view.<VBox>node("text").getChildren().add(subtitle);
        HBox header = view.root();
        if (trailing != null) {
            if (trailing instanceof Region region) region.setMinWidth(Region.USE_PREF_SIZE);
            header.getChildren().add(trailing);
        }
        return header;
    }

    public static HBox cardHeader(String glyph, String title, String subtitle) {
        return cardHeader(glyph, title, subtitle == null ? null : styled(subtitle, "nx-sub"), null);
    }

    // FILA CLAVE-VALOR COMPACTA DENTRO DE UNA TARJETA (LA CLAVE NO SE ENCOGE)
    public static HBox metric(String key, Node value) {
        FxmlView view = new FxmlView("/ui/components/metric.fxml");
        view.<Label>node("key").setText(key);
        HBox row = view.root();
        row.getChildren().add(value);
        return row;
    }

    // FILA DE TABLA CON COLUMNAS: CADA CELDA SE DIMENSIONA POR SU TableColumnSpec (ANCHO FIJO O ELASTICO CON MINIMO BASE)
    public static HBox columnRow(boolean rule, TableColumnSpec[] cols, Node... cells) {
        HBox row = new HBox(8);
        row.setAlignment(Pos.CENTER_LEFT);
        row.setPadding(new Insets(rule ? 7 : 4, 4, rule ? 7 : 4, 4));
        if (rule) row.getStyleClass().add("nx-row-rule");
        for (int i = 0; i < cols.length; i++) {
            TableColumnSpec c = cols[i];
            HBox cell = new HBox(cells[i]);
            cell.setAlignment(c.align());
            if (c.grow()) {
                HBox.setHgrow(cell, Priority.ALWAYS);
                cell.setMinWidth(c.width());
                cell.setPrefWidth(c.width());
                if (cells[i] instanceof Region region) {
                    region.setMinWidth(0);
                    region.setMaxWidth(Double.MAX_VALUE);
                }
            } else {
                cell.setMinWidth(c.width());
                cell.setPrefWidth(c.width());
                cell.setMaxWidth(c.width());
            }
            row.getChildren().add(cell);
        }
        return row;
    }

    public static HBox headerRow(TableColumnSpec[] cols) {
        Node[] cells = new Node[cols.length];
        for (int i = 0; i < cols.length; i++) cells[i] = styled(cols[i].title(), "nx-table-head");
        return columnRow(false, cols, cells);
    }

    // REBUILD DE COLUMNAS DE UN GRID: N COLUMNAS EQUIREPARTIDAS Y ELASTICAS; EL BUCKET LO CACHEA CADA LLAMADOR
    public static void applyGridColumns(GridPane grid, int cols) {
        grid.getChildren().clear();
        grid.getColumnConstraints().clear();
        for (int i = 0; i < cols; i++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(100.0 / cols);
            cc.setHgrow(Priority.ALWAYS);
            grid.getColumnConstraints().add(cc);
        }
    }
    // TIPOS DE COMPONENTES Y ESTADO INTERNO
    private record PopupState(Map<Node, Boolean> disabled, List<StackPane> layers, Node focus) {}

    public enum BadgeVariant {
        AMBER("nx-badge-amber"),
        GREEN("nx-badge-green"),
        BLUE("nx-badge-blue"),
        RED("nx-badge-red");

        private final String styleClass;

        BadgeVariant(String styleClass) {
            this.styleClass = styleClass;
        }
    }

    // COLUMNA DE TABLA: TÍTULO, ANCHO BASE, ALINEACIÓN Y REPARTO DEL ESPACIO SOBRANTE.
    public record TableColumnSpec(String title, double width, Pos align, boolean grow) {}

    // COMBINA GLIFO, COLOR Y DESCRIPCIÓN PARA NO COMUNICAR EL ESTADO SOLO CON COLOR.
    public static final class StatePill {
        public final Region node;
        private final Label glyph;
        private final Label[] tinted;
        private final Tooltip tip = tooltip();
        private State state;

        public StatePill(Region node, Label glyph, Label... tinted) {
            this.node = node;
            this.glyph = glyph;
            this.tinted = tinted;
            glyph.getStyleClass().add("nx-status-glyph");
            Tooltip.install(node, tip);
        }

        public void set(State st, String tipText) {
            // EL COLOR SOLO INVALIDA CSS CUANDO CAMBIA EL ESTADO; EL DETALLE SIGUE ACTUALIZÁNDOSE.
            if (state != st) {
                state = st;
                glyph.setText(stateGlyph(st));
                String cls = stateClass(st);
                node.getStyleClass().removeAll("nx-state-good", "nx-state-warn", "nx-state-bad", "nx-state-neutral");
                node.getStyleClass().add(stateSurfaceClass(st));
                for (Label label: tinted) {
                    label.getStyleClass().removeAll("nx-good", "nx-bad", "nx-warn", "nx-neutral");
                    label.getStyleClass().add(cls);
                }
            }
            tip.setText(tipText);
            node.setAccessibleText(tipText);
        }
    }

    public record VerdictRow(StatePill pill, Label value) {}

    @FunctionalInterface
    public interface NoticeSink {
        void update(String id, String title, State state, boolean measured, Node target, Runnable reveal);
    }
}
