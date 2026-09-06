package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.net.DeviceKind;
import com.nexus.diagnosis.report.State;
import javafx.animation.PauseTransition;
import javafx.beans.binding.Bindings;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.*;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.*;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;
import javafx.util.Duration;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

// FÁBRICA DE COMPONENTES NEXUS CON PALETA FLUENT E ICONOS FONT AWESOME.
// FUENTE ÚNICA DE LOS COLORES, PUBLICADOS COMO CONSTANTES Y TOKENS CSS.
public final class Fluent {
    private static final Marker IT = MarkerManager.getMarker(Fluent.class.getSimpleName());
    private static final Object POPUPS = new Object();

    private record PopupState(Map<Node, Boolean> disabled, List<StackPane> layers, Node focus) {}

    // TIPOGRAFIAS: TEXTO DEL SISTEMA E ICONOS FONT AWESOME SOLID EMPAQUETADOS
    static final String MONO_FONT = "Consolas";
    static final String ICON_FONT = iconFamily("/fonts/fa-solid-900.ttf");
    static final String BRAND_FONT = iconFamily("/fonts/fa-brands-400.ttf");

    // ESCALA TIPOGRAFICA (ARGUMENTOS Java DE TAMANO): LOS MISMOS NUMEROS VIVEN EN LAS CLASES nx-* DE nexus.css
    public static final double SCALE_VALUE = 15;   // VALORES PRINCIPALES: NOMBRES, IPs, UNIDADES
    static final double SCALE_LABEL = 13.5;   // VALORES SECUNDARIOS Y ETIQUETAS
    public static final double SCALE_TAG = 12.5;     // TAGS, PIES DE ESTADISTICA Y PILDORAS DE TEXTO
    static final double SCALE_MICRO = 11.5; // NOTAS DIMINUTAS (LECTURA CENTRAL DEL VELOCIMETRO, SUBTEXTO MONO)

    // ===================== PALETA (FUENTE UNICA) =====================
    // BASE
    static final String BG = "#202020";
    static final String SURFACE = "#262626";
    static final String CARD = "#2b2b2b";
    public static final String TEXT = "#ffffff";
    // RAMPA NEUTRA
    static final String N300 = "rgba(255,255,255,0.85)";
    public static final String N400 = "rgba(255,255,255,0.65)";
    public static final String N500 = "rgba(255,255,255,0.50)";
    static final String N600 = N500;
    static final String N700 = "rgba(255,255,255,0.12)";
    static final String N800 = "rgba(255,255,255,0.07)";
    static final String N900 = "#1c1c1c";
    // ACENTO MORADO NEXUS: BASE, HOVER, PRESIONADO Y PRIMER PLANO
    static final String ACCENT = "#8C5DC4";
    static final String ACCENT_200 = "#C8A6EE";
    public static final String ACCENT_300 = ACCENT_200;
    static final String ACCENT_400 = "#976BCE";
    static final String ACCENT_600 = "#7E4FB5";
    static final String ACCENT_800 = "rgba(140,93,196,0.30)";
    static final String ACCENT_900 = "rgba(140,93,196,0.16)";
    // SEMANTICOS FUERA DE LA RAMPA
    static final String GREEN = "#86D996";
    static final String AMBER = "#F4D35E";
    public static final String RED = "#FF99A4";
    static final String GOOD_SURFACE = "rgba(91,166,107,0.12)";
    static final String WARN_SURFACE = "rgba(224,180,0,0.10)";
    static final String BAD_SURFACE = "rgba(196,43,28,0.12)";
    static final String GOOD_BORDER = "rgba(91,166,107,0.25)";
    static final String WARN_BORDER = "rgba(224,180,0,0.22)";
    static final String BAD_BORDER = "rgba(196,43,28,0.28)";
    static final String INFO_FG = "#7CC0E0";
    static final String SUCCESS = "#5BA66B";
    static final String WARNING = "#E0B400";
    static final String DANGER = "#C42B1C";
    static final String INFO = "#3A8EBA";
    static final String SIDE = "#1a1a1a";
    static final String CARD_HOVER = "#323232";
    static final String FILL = "rgba(255,255,255,0.06)";
    static final String FILL_STRONG = "rgba(255,255,255,0.10)";
    public static final String INK = TEXT;

    // COLORES PRECALCULADOS PARA CANVAS (Sparkline, Gauge): EVITAN REPARSEAR HEX POR FOTOGRAMA
    public static final Color C_ACCENT = Color.web(ACCENT);
    static final Color C_ACCENT_200 = Color.web(ACCENT_200);
    static final Color C_ACCENT_300 = Color.web(ACCENT_300);
    static final Color C_ACCENT_600 = Color.web(ACCENT_600);
    public static final Color C_GREEN = Color.web(GREEN);
    public static final Color C_AMBER = Color.web(AMBER);
    static final Color C_INFO = Color.web(INFO_FG);
    static final Color C_N500 = Color.web(N500);
    public static final Color C_N800 = Color.web(N800);
    static final Color C_SURFACE = Color.web(SURFACE);
    static final Color C_INFO_BASE = Color.web(INFO);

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

    static final String I_MORE = "\uF141", I_EYE = "\uF06E", I_EYE_SLASH = "\uF070", I_TABLET = "\uF3FA";
    static final String I_WIFI = "\uF1EB", I_BLUETOOTH = "\uF293";
    public static final String I_SAVE = "\uF0C7";

    private Fluent() {}

    private static String iconFamily(String resource) {
        try (InputStream in = Fluent.class.getResourceAsStream(resource)) {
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

    static String tokens() {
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
        tok(b, "fill", FILL);
        tok(b, "fill-strong", FILL_STRONG);
        tok(b, "accent-hi", ACCENT_400);
        tok(b, "accent-lo", ACCENT_600);
        tok(b, "accent-fg", ACCENT_300);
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
    static Label glyph(String glyph, double size) {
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

    public static Button button(String text, String glyph, boolean accent) {
        Button button = new Button(text);
        if (glyph != null) button.setGraphic(glyph(glyph, 18));
        button.getStyleClass().add("nx-btn");
        if (accent) button.getStyleClass().add("nx-btn-accent");
        return button;
    }

    public static Button iconButton(String glyph, String tooltip, Runnable action) {
        Label graphic = glyph(glyph, 20);
        graphic.setMinSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        return iconButton(graphic, tooltip, action);
    }

    public static Button iconButton(Node graphic, String tooltip, Runnable action) {
        Button button = button("", null, false);
        button.setGraphic(graphic);
        button.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        button.getStyleClass().add("nx-btn-icon");
        button.setAccessibleText(tooltip);
        button.setTooltip(new Tooltip(tooltip));
        button.setOnAction(event -> action.run());
        return button;
    }

    public static ImageView nexusLogo() {
        return new ImageView(new Image(Fluent.class.getResource("/ui/icon.png").toExternalForm(), 28, 28, true, true));
    }

    public static HBox toolbar(Node leading, Node... options) {
        HBox actions = new HBox(10, options);
        actions.setAlignment(Pos.CENTER_RIGHT);
        actions.setMinWidth(Region.USE_PREF_SIZE);
        HBox bar = new HBox(16, leading, hgrow(), actions);
        bar.getStyleClass().add("nx-toolbar");
        return bar;
    }

    static VBox dialogPanel(String glyph, String title, String subtitle, Region body, Button... buttons) {
        Label name = styled(title, "nx-card-title-lg");
        name.setWrapText(true);
        name.setMinSize(0, Region.USE_PREF_SIZE);
        HBox titleRow = new HBox(12, iconChip(glyph), name);
        titleRow.getStyleClass().add("nx-dialog-heading");
        titleRow.setAlignment(Pos.CENTER_LEFT);
        VBox heading = new VBox(4, titleRow);
        if (subtitle != null && !subtitle.isBlank()) {
            Label detail = styled(subtitle, "nx-sub");
            detail.setWrapText(true);
            heading.getChildren().add(detail);
        }
        heading.setMinHeight(Region.USE_PREF_SIZE);
        HBox actions = new HBox(10, buttons);
        actions.getStyleClass().add("nx-dialog-actions");
        body.setMinSize(0, 0);
        VBox.setVgrow(body, Priority.ALWAYS);
        VBox panel = card(12, heading, body, actions);
        panel.getStyleClass().add("nx-dialog");
        return panel;
    }

    static Runnable message(StackPane owner, String glyph, State state, String title, String message) {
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

    static Region sectionDivider() {
        Region divider = new Region();
        divider.getStyleClass().add("nx-section-divider");
        divider.setMouseTransparent(true);
        return divider;
    }

    // SOLO LA ULTIMA CAPA RECIBE ENTRADA; UN RESULTADO ASINCRONO PUEDE CERRAR UNA CAPA ANTERIOR.
    static Runnable popup(StackPane owner, Region panel, double width, double height, Runnable onClose) {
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
        owner.getChildren().add(overlay);
        overlay.requestFocus();
        return dismiss;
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
    static TextField sel(String text, double size, String color) {
        TextField t = new TextField(text);
        t.setEditable(false);
        t.getStyleClass().add("nx-value-field");
        t.setStyle("-fx-font-family: '" + MONO_FONT + "'; -fx-font-size: " + size + "px; -fx-text-fill: " + color + ";");
        t.setPrefColumnCount(Math.max(1, text.length()));
        return t;
    }

    // CELDA MONOESPACIADA COPIABLE PARA TABLAS: CLIC COPIA AL PORTAPAPELES Y PARPADEA "Copiado"
    static Label copyCell(String text, double size, String color) {
        Label l = mono(text, size, color);
        l.getStyleClass().addAll("nx-clickable", "nx-copy");
        l.setFocusTraversable(true);
        l.setAccessibleText("Copiar " + text);
        Tooltip.install(l, new Tooltip("Clic o Intro para copiar"));
        Runnable copy = () -> {
            ClipboardContent cc = new ClipboardContent();
            cc.putString(text);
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

    // VARIANTE SEMÁNTICA DE UNA INSIGNIA COMPACTA.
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
    static String glyphFor(DeviceKind kind) {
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
    public static VBox card(double spacing, Region... children) {
        VBox v = new VBox(spacing, children);
        v.getStyleClass().add("nx-card");
        v.setMinWidth(0);
        return v;
    }

    // ESPACIADOR ELASTICO HORIZONTAL
    public static Region hgrow() {
        Region r = new Region();
        HBox.setHgrow(r, Priority.ALWAYS);
        return r;
    }

    // SCROLL HORIZONTAL LOCAL PARA TABLAS ANCHAS: EVITA QUE UNA COLUMNA FIJA ENSANCHE TODO EL DASHBOARD
    static ScrollPane tableScroll(Node content) {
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

    // COLUMNA DE TABLA: TITULO DE ENCABEZADO, ANCHO BASE, ALINEACION Y SI ABSORBE EL SOBRANTE
    record Col(String title, double width, Pos align, boolean grow) {}

    // PILDORA DE ESTADO CONMUTABLE: GLIFO + COLOR (POR CLASE CSS) SEGUN State, CON TOOLTIP DE SELLO DE TIEMPO
    static final class StatePill {
        final Region node;
        private final Label glyph;
        private final Label[] tinted;
        private final Tooltip tip = new Tooltip();

        StatePill(Region node, Label glyph, Label... tinted) {
            this.node = node;
            this.glyph = glyph;
            this.tinted = tinted;
            glyph.getStyleClass().add("nx-status-glyph");
            Tooltip.install(node, tip);
        }

        void set(State st, String tipText) {
            glyph.setText(stateGlyph(st));
            String cls = stateClass(st);
            node.getStyleClass().removeAll("nx-state-good", "nx-state-warn", "nx-state-bad", "nx-state-neutral");
            node.getStyleClass().add(stateSurfaceClass(st));
            for (Label l: tinted) {
                l.getStyleClass().removeAll("nx-good", "nx-bad", "nx-warn", "nx-neutral");
                l.getStyleClass().add(cls);
            }
            tip.setText(tipText);
            node.setAccessibleText(tipText);
        }
    }

    // LINEA DE VEREDICTO: GLIFO DE FORMA DISTINTA + VALOR CON COLOR DE ESTADO Y TOOLTIP; NUNCA COLOR SOLO
    record VLine(StatePill pill, Label value) {}

    static String stateGlyph(State s) {
        return switch (s) {
            case GOOD -> I_CHECK_C;
            case BAD -> I_X_C;
            case AMBER -> I_WARN;
            case NEUTRAL -> I_MORE;
        };
    }

    static String stateClass(State s) {
        return switch (s) {
            case GOOD -> "nx-good";
            case BAD -> "nx-bad";
            case AMBER -> "nx-warn";
            case NEUTRAL -> "nx-neutral";
        };
    }

    static String stateSurfaceClass(State state) {
        return switch (state) {
            case GOOD -> "nx-state-good";
            case BAD -> "nx-state-bad";
            case AMBER -> "nx-state-warn";
            case NEUTRAL -> "nx-state-neutral";
        };
    }

    static void boxState(Region box, State state) {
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

    static Label statusIcon(State state, String message) {
        Label icon = glyph(stateGlyph(state), 18);
        icon.getStyleClass().addAll("nx-status-glyph", stateClass(state), stateSurfaceClass(state));
        Tooltip.install(icon, new Tooltip(message));
        icon.setAccessibleText(message);
        return icon;
    }

    static VLine vline() {
        Label g = glyph(stateGlyph(State.NEUTRAL), 18);
        Label v = styled("—", "nx-verdict-val");
        HBox box = new HBox(6, g, v);
        box.setAlignment(Pos.CENTER_LEFT);
        box.setMaxWidth(Region.USE_PREF_SIZE);
        box.getStyleClass().add("nx-state-badge");
        StatePill p = new StatePill(box, g, g, v);
        p.set(State.NEUTRAL, "Sin medir");
        return new VLine(p, v);
    }

    // FIJA TEXTO + ESTADO (COLOR/GLIFO) + TOOLTIP DE UNA LINEA DE VEREDICTO EN UNA SOLA LLAMADA
    static void setV(VLine ln, State st, String text, String tip) {
        ln.value().setText(text);
        ln.pill().set(st, tip);
    }

    // ETIQUETA CON TAMANO Y COLOR INLINE
    static Label colored(String text, double size, String color) {
        Label l = new Label(text);
        l.setStyle("-fx-font-size: " + size + "px; -fx-text-fill: " + color + ";");
        return l;
    }

    // LINEA TENUE DE MARCADOR MIENTRAS AUN NO HAY DATOS REALES
    static Label hint(String text) {
        Label l = colored(text, SCALE_LABEL, N500);
        l.setPadding(new Insets(10, 0, 10, 2));
        return l;
    }

    // ENCABEZADO DE TARJETA CON SUBTITULO MUTABLE Y ACCESORIO OPCIONAL
    public static HBox head(String glyph, String title, Label sub, Node trailing) {
        VBox texts = new VBox(styled(title, "nx-card-title"));
        texts.setMinWidth(0);
        if (sub != null) texts.getChildren().add(sub);
        HBox.setHgrow(texts, Priority.ALWAYS);
        HBox h = new HBox(10, iconChip(glyph), texts);
        h.getStyleClass().add("nx-card-header");
        if (trailing != null) h.getChildren().add(trailing);
        return h;
    }

    public static HBox head(String glyph, String title, String subtitle) {
        return head(glyph, title, subtitle == null ? null : styled(subtitle, "nx-sub"), null);
    }

    // FILA CLAVE-VALOR COMPACTA DENTRO DE UNA TARJETA (LA CLAVE NO SE ENCOGE)
    static HBox metric(String key, Node val) {
        Label k = styled(key, "nx-sub");
        k.setMinWidth(92);
        HBox h = new HBox(8, k, val);
        h.setAlignment(Pos.CENTER_LEFT);
        return h;
    }

    // FILA DE TABLA CON COLUMNAS: CADA CELDA SE DIMENSIONA POR SU Col (ANCHO FIJO O ELASTICO CON MINIMO BASE)
    static HBox columnRow(boolean rule, Col[] cols, Node... cells) {
        HBox row = new HBox(8);
        row.setAlignment(Pos.CENTER_LEFT);
        row.setPadding(new Insets(rule ? 7 : 4, 4, rule ? 7 : 4, 4));
        if (rule) row.getStyleClass().add("nx-row-rule");
        for (int i = 0; i < cols.length; i++) {
            Col c = cols[i];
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

    static HBox headerRow(Col[] cols) {
        Node[] cells = new Node[cols.length];
        for (int i = 0; i < cols.length; i++) cells[i] = styled(cols[i].title(), "nx-table-head");
        return columnRow(false, cols, cells);
    }

    // REBUILD DE COLUMNAS DE UN GRID: N COLUMNAS EQUIREPARTIDAS Y ELASTICAS; EL BUCKET LO CACHEA CADA LLAMADOR
    static void applyGridColumns(GridPane grid, int cols) {
        grid.getChildren().clear();
        grid.getColumnConstraints().clear();
        for (int i = 0; i < cols; i++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(100.0 / cols);
            cc.setHgrow(Priority.ALWAYS);
            grid.getColumnConstraints().add(cc);
        }
    }
}
