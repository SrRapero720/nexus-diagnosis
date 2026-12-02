package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.State;
import java.io.InputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import javafx.animation.PauseTransition;
import javafx.beans.binding.Bindings;
import javafx.css.Styleable;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.*;
import javafx.scene.Node;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;
import javafx.util.Duration;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/** Fábrica de componentes NeXus con paleta Fluent e iconos Font Awesome. */
public final class Components {
    private static final Marker IT = MarkerManager.getMarker(Components.class.getSimpleName());
    private static final Object POPUPS = new Object();
    private static final Object DISMISS = new Object();
    private static final Object TIP = new Object();
    private static final Object HELD = new Object();
    private static final String COPY_HINT = "Clic o Intro para copiar";
    public static final String DETAIL_HINT = "\nClic o Intro para ver el detalle";

    // TIPOGRAFIAS: TEXTO DEL SISTEMA E ICONOS FONT AWESOME SOLID EMPAQUETADOS
    public static final String ICON_FONT = iconFamily("/fonts/fa-solid-900.ttf");
    public static final String BRAND_FONT = iconFamily("/fonts/fa-brands-400.ttf");

    // nexus.css ELIGE EL PESO POR NOMBRE DE FAMILIA: SI WINDOWS NO TRAE UNA, JAVAFX CAE A LA FUENTE DEL SISTEMA EN SILENCIO
    static {
        final List<String> families = Font.getFamilies();
        LOGGER.debug(IT, "Text font families: {} of {}", families.stream()
                .filter(family -> family.startsWith("Segoe UI") || family.startsWith("Consolas")).toList(), families.size());
        for (final String family: List.of("Segoe UI", "Segoe UI Semibold", "Consolas"))
            if (!families.contains(family)) LOGGER.warn(IT, "Text font family {} is missing, the system font replaces it", family);
    }

    // ESCALA TIPOGRAFICA EN px ENTEROS (PRISM REDONDEA LOS AVANCES): LA MISMA ESCALA DE LAS CLASES nx-* DE nexus.css
    public static final double SCALE_VALUE = 14;   // VALORES PRINCIPALES: NOMBRES, IPs, UNIDADES
    public static final double SCALE_LABEL = 13;   // VALORES SECUNDARIOS Y ETIQUETAS
    public static final double SCALE_TAG = 12;     // TAGS, PIES DE ESTADISTICA Y PILDORAS DE TEXTO
    public static final double SCALE_MICRO = 11;   // NOTAS DIMINUTAS (LECTURA CENTRAL DEL VELOCIMETRO, SUBTEXTO MONO)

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
    public static final String N600 = "rgba(255,255,255,0.18)";
    public static final String N700 = "rgba(255,255,255,0.12)";
    public static final String N800 = "rgba(255,255,255,0.07)";
    public static final String N900 = "#1c1c1c";
    // ACENTO MORADO NEXUS: BASE, HOVER, PRESIONADO Y PRIMER PLANO
    public static final String ACCENT = "#8C5DC4";
    public static final String ACCENT_300 = "#C8A6EE";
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
    public static final String INFO_BORDER = "rgba(58,142,186,0.50)";
    public static final String INFO_SURFACE = "rgba(58,142,186,0.12)";
    public static final String INFO_FG = "#7CC0E0";
    public static final String SUCCESS = "#5BA66B";
    public static final String WARNING = "#E0B400";
    public static final String DANGER = "#C42B1C";
    public static final String INFO = "#3A8EBA";
    public static final String SIDE = "#1a1a1a";
    public static final String CARD_HOVER = "#323232";
    public static final String FILL = "rgba(255,255,255,0.06)";
    public static final String FILL_STRONG = "rgba(255,255,255,0.10)";
    public static final String OVERLAY = "rgba(0,0,0,0.60)";
    // FONDO PROPIO DE LOS BANNERS PNG: LA IMAGEN SE FUNDE CON EL PANEL QUE LA ENMARCA
    public static final String BANNER = "#1b1b1b";

    // COLORES PRECALCULADOS PARA CANVAS (LatencyChart, SpeedGauge): EVITAN REPARSEAR HEX POR FOTOGRAMA
    public static final Color C_ACCENT = Color.web(ACCENT);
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

    // GLIFOS DE FONT AWESOME FREE 5.15.3 SOLID (SIL OFL). LA MISMA FAMILIA VISUAL DE NEXUS
    public static final String I_SETTING = "\uF013", I_REFRESH = "\uF2F1", I_GLOBE = "\uF0AC",
            I_NETWORK = "\uF6FF", I_UNLOCK = "\uF09C", I_LOCK = "\uF023", I_SHIELD = "\uF3ED", I_HEART = "\uF21E",
            I_ROUTE = "\uF4D7", I_SPEED = "\uF3FD", I_CHECK_C = "\uF058", I_X_C = "\uF057", I_WARN = "\uF071",
            I_CERT = "\uF0A3", I_UP = "\uF062", I_DOWN = "\uF063", I_DEVICES = "\uF6FF",
            I_LAPTOP = "\uF109", I_PHONE = "\uF3CD", I_PC = "\uF108", I_TV = "\uF26C",
            I_PRINT = "\uF02F", I_CONSOLE = "\uF11B", I_SPEAKER = "\uF028", I_BULB = "\uF0EB",
            I_VIDEO = "\uF03D", I_HDD = "\uF0A0", I_BACK = "\uF060", I_WATCH = "\uF2F2",
            I_ADD = "\uF067", I_DELETE = "\uF2ED", I_CHECK = "\uF00C", I_STREAM = "\uF550",
            I_EDIT = "\uF044", I_POWER = "\uF011", I_PORTS = "\uF796";
    // TABLETA (tablet-alt), ESCANER (fax) Y REPRODUCTOR DE STREAMING (play-circle)
    public static final String I_TABLET = "\uF3FA", I_SCANNER = "\uF1AC", I_MEDIA = "\uF144";

    public static final String I_MORE = "\uF141", I_EYE = "\uF06E", I_EYE_SLASH = "\uF070", I_TOOLS = "\uF7D9", I_BAN = "\uF05E";
    public static final String I_WIFI = "\uF1EB", I_BLUETOOTH = "\uF293";
    // GLIFOS QUE VIVEN EN LA FUENTE DE MARCAS, NO EN LA SOLIDA
    private static final Set<String> BRAND_GLYPHS = Set.of(I_BLUETOOTH);
    public static final String I_SAVE = "\uF0C7";
    public static final String I_HOPS = "\uF0CB", I_HOT = "\uF7E4", I_DOT = "\uF111";
    public static final String I_INFO = "\uF05A", I_MINUS_C = "\uF056";
    // ARBOL DE PRUEBAS (sitemap)
    public static final String I_SITEMAP = "\uF0E8";

    private Components() {}

    private static String iconFamily(String resource) {
        try (InputStream in = Components.class.getResourceAsStream(resource)) {
            if (in == null) throw new IOException("missing resource");
            Font loaded = Font.loadFont(in, 16);
            if (loaded == null) throw new IOException("JavaFX rejected the font");
            return loaded.getFamily();
        } catch (IOException | RuntimeException e) {
            LOGGER.error(IT, "Could not load the required icon font {}", resource, e);
            throw new IllegalStateException("Could not load the icon font", e);
        }
    }

    // COLORES BUSCABLES -nx-* PARA LA HOJA DE PALETA QUE SE APLICA A CADA ESCENA
    private static final String TOKENS = buildTokens();

    /** Devuelve los tokens CSS de la paleta. */
    public static String tokens() {
        return TOKENS;
    }

    private static String buildTokens() {
        StringBuilder b = new StringBuilder(820);
        tok(b, "bg", BG);
        tok(b, "text", TEXT);
        tok(b, "ink", TEXT);
        tok(b, "accent", ACCENT);
        tok(b, "accent-border", ACCENT_800);
        tok(b, "accent-surface", ACCENT_900);
        tok(b, "good-surface", GOOD_SURFACE);
        tok(b, "warn-surface", WARN_SURFACE);
        tok(b, "bad-surface", BAD_SURFACE);
        tok(b, "good-border", GOOD_BORDER);
        tok(b, "warn-border", WARN_BORDER);
        tok(b, "bad-border", BAD_BORDER);
        tok(b, "info-border", INFO_BORDER);
        tok(b, "info-surface", INFO_SURFACE);
        tok(b, "thumb", N600);
        tok(b, "bg-side", SIDE);
        tok(b, "bg-card", CARD);
        tok(b, "bg-cardh", CARD_HOVER);
        tok(b, "bg-modal", SURFACE);
        tok(b, "bg-inset", N900);
        tok(b, "overlay", OVERLAY);
        tok(b, "bg-banner", BANNER);
        tok(b, "text-soft", N300);
        tok(b, "text-muted", N400);
        tok(b, "text-subtle", N500);
        tok(b, "border", N800);
        tok(b, "border-strong", N700);
        tok(b, "connector", N500);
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

    // ===================== TEXTO E ICONOS =====================

    /** Verdadero si el glifo vive en la fuente de marcas (Bluetooth) y no en la sólida. */
    public static boolean brandGlyph(String glyph) {
        return BRAND_GLYPHS.contains(glyph);
    }

    /** Crea un glifo sin color inline, cuyo tono fija una clase CSS de estado. */
    public static Label glyph(String glyph, double size) {
        Label l = new Label(glyph);
        boolean brand = brandGlyph(glyph);
        l.setFont(Font.font(brand ? BRAND_FONT : ICON_FONT, size));
        l.getStyleClass().add("nx-glyph");
        if (brand) l.getStyleClass().add("nx-brand-glyph");
        l.setStyle("-fx-font-size: " + size + "px;");
        return l;
    }

    /** Crea un icono del tamaño y el tono indicados. */
    public static Label icon(String glyph, double size, Tone tone) {
        Label l = glyph(glyph, size);
        l.getStyleClass().add(tone.style);
        return l;
    }

    /** Crea una etiqueta con una clase de estilo. */
    public static Label styled(String text, String styleClass) {
        Label l = new Label(text);
        l.getStyleClass().add(styleClass);
        return l;
    }

    /** Crea una etiqueta con tamaño inline y tono de la paleta. */
    public static Label colored(String text, double size, Tone tone) {
        Label l = new Label(text);
        l.setStyle("-fx-font-size: " + size + "px;");
        l.getStyleClass().add(tone.style);
        return l;
    }

    /** Crea una línea tenue de marcador mientras no hay datos reales. */
    public static Label hint(String text) {
        Label l = colored(text, SCALE_LABEL, Tone.SUBTLE);
        l.setPadding(new Insets(10, 0, 10, 2));
        return l;
    }

    /** Crea una etiqueta en forma de píldora con la variante indicada. */
    public static Label tag(String text, String variant) {
        Label l = new Label(text);
        l.getStyleClass().addAll("nx-tag", variant);
        return l;
    }

    /** Crea una insignia pequeña con borde ámbar. */
    public static Label badge(String text) {
        Label l = new Label(text);
        l.getStyleClass().add("nx-badge");
        return l;
    }

    /** Crea una insignia con el tono semántico indicado, y ámbar usa el estilo predeterminado. */
    public static Label badge(String text, BadgeVariant variant) {
        Label l = badge(text);
        if (variant != null && variant != BadgeVariant.AMBER) l.getStyleClass().add(variant.styleClass);
        return l;
    }

    /** Devuelve el icono según el tipo de dispositivo detectado. */
    public static String glyphFor(DeviceKind kind) {
        return switch (kind) {
            // ROUTER U ONT CON EL MISMO GLIFO DE RUTA QUE EL BOSQUEJO. LOS PUNTOS DE ACCESO CON EL DE WI-FI
            case ROUTER -> I_ROUTE;
            case ACCESS_POINT -> I_WIFI;
            case LAPTOP -> I_LAPTOP;
            case DESKTOP, COMPUTER -> I_PC;
            case PHONE, ANDROID, IPHONE -> I_PHONE;
            case TABLET -> I_TABLET;
            case WATCH -> I_WATCH;
            case TV -> I_TV;
            case STREAMER -> I_MEDIA;
            case PRINTER -> I_PRINT;
            case SCANNER -> I_SCANNER;
            case CONSOLE -> I_CONSOLE;
            case SPEAKER -> I_SPEAKER;
            case IOT -> I_BULB;
            case NAS -> I_HDD;
            case CAMERA -> I_VIDEO;
            case GENERIC -> I_DEVICES;
        };
    }

    // ===================== VALORES COPIABLES =====================

    /** Crea una celda de texto que se copia al hacer clic. */
    public static Label copyCell(String text, double size, Tone tone) {
        return copyCell(text, text, null, size, tone);
    }

    /** Crea una celda donde clic o intro copian copyText y parpadea "Copiado", con detail encabezando su único tooltip. */
    public static Label copyCell(String text, String copyText, String detail, double size, Tone tone) {
        Label l = new Label(text);
        l.setStyle("-fx-font-size: " + size + "px;");
        l.getStyleClass().addAll("nx-mono", tone.style, "nx-clickable", "nx-copy");
        l.setFocusTraversable(true);
        tip(l, detail == null || detail.isBlank() ? COPY_HINT : detail + "\n" + COPY_HINT);
        l.setAccessibleText("Copiar " + copyText);
        Runnable copy = () -> {
            clipboard(copyText);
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

    /** Crea una línea de valor alineada a la derecha y recortada con elipsis, copiable solo si copy tiene texto. */
    public static HBox valueLine(String shown, String copy, String detail, Tone tone, Node marker) {
        Label value = copy != null && !copy.isBlank() ? copyCell(shown, copy, detail, SCALE_TAG, tone)
                : detail == null ? colored(shown, SCALE_TAG, tone) : tip(colored(shown, SCALE_TAG, tone), detail);
        value.setAlignment(Pos.CENTER_RIGHT);
        value.setMinWidth(0);
        value.setMaxWidth(Double.MAX_VALUE);
        value.setTextOverrun(OverrunStyle.ELLIPSIS);
        HBox.setHgrow(value, Priority.ALWAYS);
        HBox line = new HBox(7, value);
        if (marker != null) line.getChildren().add(marker);
        line.setAlignment(Pos.CENTER_RIGHT);
        line.setMinWidth(0);
        line.setMaxWidth(Double.MAX_VALUE);
        return line;
    }

    /** Copia el texto al portapapeles del sistema. */
    public static void clipboard(String text) {
        ClipboardContent content = new ClipboardContent();
        content.putString(text);
        Clipboard.getSystemClipboard().setContent(content);
    }

    // ===================== BOTONES Y SELECTORES =====================

    /** Crea un botón con texto, icono y badge opcionales, con estilo y accesibilidad compartidos. */
    public static Button button(String text, String glyph, boolean accent) {
        return button(text, glyph == null ? null : glyph(glyph, 15), null, accent);
    }

    /** Crea un botón con texto, gráfico y badge opcionales. */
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
            content.getChildren().addAll(collapseEmpty(title), badge);
            button.setGraphic(content);
            button.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        }
        if ((text == null || text.isBlank()) && graphic != null && badge == null) {
            button.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
            button.getStyleClass().add("nx-btn-icon");
        }
        return button;
    }

    /** Crea un botón de texto que ejecuta la acción. */
    public static Button textButton(String text, Runnable action) {
        Button button = button(text, null, false);
        button.setOnAction(event -> action.run());
        return button;
    }

    /** Crea un botón de icono con tooltip que ejecuta la acción. */
    public static Button iconButton(String glyph, String hint, Runnable action) {
        Label graphic = glyph(glyph, 18);
        graphic.setMinSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        return iconButton(graphic, hint, action);
    }

    /** Crea un botón con un gráfico propio y tooltip que ejecuta la acción. */
    public static Button iconButton(Node graphic, String hint, Runnable action) {
        Button button = tip(button("", graphic, null, false), hint);
        button.setOnAction(event -> action.run());
        return button;
    }

    /** Crea un botón de icono conmutable con tooltip. */
    public static ToggleButton iconToggleButton(String glyph, String hint) {
        ToggleButton button = new ToggleButton();
        button.setGraphic(glyph(glyph, 18));
        button.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        button.getStyleClass().addAll("nx-btn", "nx-btn-icon");
        return tip(button, hint);
    }

    /** Crea un selector segmentado con las opciones dadas. */
    public static <T> Segmented<T> segmented(List<T> options, Function<T, String> label, Function<T, String> glyph,
                                             T selected, Consumer<T> onSelect) {
        return new Segmented<>(options, label, glyph, null, selected, onSelect);
    }

    /** Selector segmentado de texto cuyos botones llevan un marcador gráfico antes del texto y crecen como el modo texto. */
    public static <T> Segmented<T> markedSegmented(List<T> options, Function<T, String> label, Function<T, Node> marker,
                                                   T selected, Consumer<T> onSelect) {
        return new Segmented<>(options, label, null, marker, selected, onSelect);
    }

    /** Barra de título: el nodo principal a la izquierda, las acciones a la derecha y la marca centrada en la ventana. */
    public static StackPane toolbar(Node leading, Node... options) {
        FxmlView view = new FxmlView("/ui/components/toolbar.fxml");
        HBox actions = view.node("actions");
        actions.getChildren().setAll(options);
        HBox bar = view.node("bar");
        bar.getChildren().addFirst(leading);
        StackPane root = view.root();
        // LA MARCA SE CARGA AL DOBLE DE SU ALTO PARA PANTALLAS HiDPI Y SE ENCOGE ANTES QUE PISAR EL NODO PRINCIPAL O
        // LAS ACCIONES: SU ANCHO ES LO QUE SOBRA DESDE EL CENTRO HASTA EL MAYOR DE LOS DOS LADOS
        ImageView brand = new ImageView(new Image(Components.class.getResource("/ui/banner-diagnosis-wide-alpha.png").toExternalForm(),
                0, 88, true, true));
        brand.setPreserveRatio(true);
        brand.setSmooth(true);
        brand.setMouseTransparent(true);
        brand.setFitHeight(44);
        brand.fitWidthProperty().bind(Bindings.createDoubleBinding(() -> {
            Insets padding = root.getInsets();
            double side = Math.max(leading.getLayoutBounds().getWidth(), actions.getWidth()) + bar.getSpacing();
            return Math.max(1, root.getWidth() - padding.getLeft() - padding.getRight() - 2 * side);
        }, root.widthProperty(), root.insetsProperty(), leading.layoutBoundsProperty(), actions.widthProperty()));
        StackPane.setAlignment(brand, Pos.CENTER);
        root.getChildren().add(brand);
        return root;
    }

    // ===================== TOOLTIPS Y VISIBILIDAD =====================

    /** Crea un tooltip vacío que se queda mientras el puntero repose sobre el nodo. */
    public static Tooltip tooltip() {
        return tooltip("");
    }

    /** Crea un tooltip con el texto que se queda mientras el puntero repose sobre el nodo. */
    public static Tooltip tooltip(String text) {
        Tooltip tooltip = new Tooltip(text == null ? "" : text);
        tooltip.setShowDelay(Duration.millis(500));
        tooltip.setHideDelay(Duration.millis(100));
        tooltip.setShowDuration(Duration.INDEFINITE);
        tooltip.setWrapText(true);
        tooltip.setMinWidth(0);
        tooltip.setMaxWidth(360);
        return tooltip;
    }

    /** Asigna un único tooltip al nodo y reutiliza la instancia en los cambios de texto. */
    public static <T extends Node> T tip(T node, String text) {
        String value = text == null ? "" : text;
        // UN NODO RETENIDO POR UN PRERREQUISITO CONSERVA "Requiere ..." Y GUARDA EL TEXTO PROPIO PARA CUANDO SE LIBERE
        if (node.hasProperties() && node.getProperties().get(HELD) instanceof Held held) {
            held.tip = value;
            return node;
        }
        return install(node, value);
    }

    private static <T extends Node> T install(final T node, final String value) {
        Tooltip current = node instanceof Control control ? control.getTooltip() : (Tooltip) node.getProperties().get(TIP);
        if (current != null) current.setText(value);
        else if (node instanceof Control control) control.setTooltip(tooltip(value));
        else {
            Tooltip created = tooltip(value);
            Tooltip.install(node, created);
            node.getProperties().put(TIP, created);
        }
        node.setAccessibleText(value);
        return node;
    }

    /** Muestra u oculta el nodo y deja que un nodo oculto no ocupe espacio. */
    public static void show(Node node, boolean shown) {
        node.setVisible(shown);
        node.setManaged(shown);
    }

    /** Oculta la etiqueta si está vacía para que no ocupe espacio. */
    public static <T extends Labeled> T collapseEmpty(T label) {
        label.visibleProperty().bind(label.textProperty().isNotEmpty());
        label.managedProperty().bind(label.visibleProperty());
        return label;
    }

    // ===================== DIALOGOS =====================

    /** Vuelve clicable una píldora que abre su detalle con clic, intro o espacio. */
    public static <T extends Region> T clickable(T pill, String id, Runnable open) {
        pill.setId(id);
        pill.getStyleClass().add("nx-clickable");
        pill.setFocusTraversable(true);
        pill.setOnMouseClicked(event -> open.run());
        pill.setOnKeyPressed(event -> {
            if (event.getCode() != KeyCode.ENTER && event.getCode() != KeyCode.SPACE) return;
            event.consume();
            open.run();
        });
        return pill;
    }

    /** Crea una píldora de estado clicable que abre su detalle. */
    public static Region detailPill(String id, State state, String text, String tip, Runnable open) {
        return clickable(pill(state, text, tip + DETAIL_HINT), id, open);
    }

    /** Crea el cuerpo de un detalle con secciones clave-valor dentro de un desplazamiento vertical. */
    public static Region detailBody(List<Node> sections) {
        VBox content = new VBox(6);
        content.getChildren().addAll(sections);
        ScrollPane scroll = new ScrollPane(content);
        scroll.setFitToWidth(true);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.getStyleClass().add("nx-inline-scroll");
        return scroll;
    }

    /** Crea una fila clave-valor de detalle cuyo valor se parte en líneas, y copy lo vuelve copiable. */
    public static HBox detailRow(String key, String value, boolean copy) {
        boolean missing = value == null || value.isBlank();
        Label text = copy && !missing ? copyCell(value, SCALE_TAG, Tone.SOFT)
                : colored(missing ? "-" : value, SCALE_TAG, missing ? Tone.SUBTLE : Tone.SOFT);
        text.setWrapText(true);
        text.setMinSize(0, Region.USE_PREF_SIZE);
        text.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(text, Priority.ALWAYS);
        HBox line = new HBox(9, styled(key, "nx-key"), text);
        line.setAlignment(Pos.TOP_LEFT);
        return line;
    }

    /** Crea un texto de detalle atenuado que se ajusta a varias líneas. */
    public static Label detailText(String text) {
        Label label = colored(text, SCALE_TAG, Tone.MUTED);
        label.setWrapText(true);
        label.setMinSize(0, Region.USE_PREF_SIZE);
        label.setMaxWidth(Double.MAX_VALUE);
        return label;
    }

    /** Crea el panel de un diálogo con icono, título, subtítulo, cuerpo y botones. */
    public static VBox dialogPanel(String glyph, String title, String subtitle, Region body, Button... buttons) {
        FxmlView view = new FxmlView("/ui/components/dialog.fxml");
        view.<StackPane>node("icon").getChildren().add(icon(glyph, 20, Tone.ACCENT));
        view.<Label>node("title").setText(title);
        Label detail = view.node("subtitle");
        detail.setText(subtitle);
        show(detail, subtitle != null && !subtitle.isBlank());
        body.setMinSize(0, 0);
        view.<StackPane>node("body").getChildren().add(body);
        view.<HBox>node("actions").getChildren().setAll(buttons);
        return view.root();
    }

    /** Abre un diálogo modal estándar. Los botones sin acción al abrirlo quedan como botones de cierre. */
    public static Dialog dialog(StackPane owner, String glyph, String title, String subtitle, Region body,
                                double width, double height, Runnable onClose, Button... buttons) {
        return dialog(owner, dialogPanel(glyph, title, subtitle, body, buttons), width, height, onClose);
    }

    /** Abre como modal un panel ya armado con dialogPanel, con la misma regla para sus botones de cierre. */
    public static Dialog dialog(StackPane owner, VBox panel, double width, double height, Runnable onClose) {
        Runnable dismiss = popup(owner, panel, width, height, onClose);
        for (Node action: ((HBox) panel.lookup(".nx-dialog-actions")).getChildren())
            if (action instanceof Button button && button.getOnAction() == null) button.setOnAction(event -> dismiss.run());
        return new Dialog(panel, dismiss);
    }

    /** Muestra un mensaje modal sobre el propietario y devuelve la acción que lo cierra. */
    public static Runnable message(StackPane owner, String glyph, State state, String title, String message) {
        Label description = styled(message, "nx-body");
        description.setWrapText(true);
        description.setMaxWidth(Double.MAX_VALUE);
        ScrollPane content = new ScrollPane(description);
        content.setFitToWidth(true);
        content.getStyleClass().add("nx-edge-scroll");
        Button accept = button("Aceptar", null, false);
        Dialog dialog = dialog(owner, glyph, title, null, content, 600, 280, () -> {}, accept);
        dialog.panel().setId("message-popup");
        boxState(dialog.panel(), state);
        accept.requestFocus();
        return dialog.dismiss();
    }

    /** Muestra un popup modal sobre el propietario y devuelve la acción que lo cierra, y solo la última capa recibe entrada. */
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

    /** Cierra todos los popups del propietario, del más reciente al más antiguo. */
    public static void dismissPopups(StackPane owner) {
        PopupState state = (PopupState) owner.getProperties().get(POPUPS);
        if (state == null) return;
        for (StackPane layer: List.copyOf(state.layers()).reversed()) {
            Runnable dismiss = (Runnable) layer.getProperties().get(DISMISS);
            if (dismiss != null) dismiss.run();
        }
    }

    // ===================== TARJETAS, TABLAS Y REJILLAS =====================

    /** Crea una tarjeta con los hijos apilados. */
    public static VBox card(double spacing, Node... children) {
        VBox v = new VBox(spacing, children);
        v.getStyleClass().add("nx-card");
        v.setMinWidth(0);
        return v;
    }

    /** Antepone la cabecera estándar a una tarjeta, la deja neutral y la estira para llenar su celda. */
    public static VBox card(VBox card, String glyph, String title, Node subtitle, Node trailing) {
        if (!card.getStyleClass().contains("nx-card")) card.getStyleClass().add("nx-card");
        card.getChildren().addFirst(cardHeader(glyph, title, subtitle, trailing));
        boxState(card, State.NEUTRAL);
        card.setMinWidth(0);
        card.setMaxSize(Double.MAX_VALUE, Double.MAX_VALUE);
        return card;
    }

    /** Crea el encabezado de una tarjeta con subtítulo mutable y un accesorio opcional que nunca se recorta. */
    public static HBox cardHeader(String glyph, String title, Node subtitle, Node trailing) {
        FxmlView view = new FxmlView("/ui/components/card-header.fxml");
        view.<StackPane>node("icon").getChildren().add(icon(glyph, 20, Tone.ACCENT));
        view.<Label>node("title").setText(title);
        // EL SUBTITULO SE PARTE EN LINEAS ANTES QUE RECORTARSE EN TARJETAS ESTRECHAS
        if (subtitle instanceof Label label) {
            label.setWrapText(true);
            label.setMinHeight(Region.USE_PREF_SIZE);
        }
        if (subtitle != null) view.<VBox>node("text").getChildren().add(subtitle);
        HBox header = view.root();
        if (trailing != null) {
            if (trailing instanceof Region region) region.setMinWidth(Region.USE_PREF_SIZE);
            header.getChildren().add(trailing);
        }
        return header;
    }

    /** Crea el encabezado de una tarjeta con subtítulo de texto. */
    public static HBox cardHeader(String glyph, String title, String subtitle) {
        return cardHeader(glyph, title, subtitle == null ? null : styled(subtitle, "nx-sub"), null);
    }

    /** Añade junto al título de una tarjeta o diálogo un botón que despliega el texto en una caja informativa bajo su cabecera. */
    public static <T extends VBox> T info(final T owner, final String text) {
        final Label box = infoBox(text);
        box.getStyleClass().add("nx-card-info");
        show(box, false);
        final ToggleButton chip = new ToggleButton();
        chip.getStyleClass().setAll("nx-info-chip");
        chip.setGraphic(glyph(I_INFO, 13));
        chip.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        chip.setMinSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        chip.selectedProperty().addListener((observable, before, open) -> show(box, open));
        tip(chip, "Más información");
        // LA PRIMERA FILA DEL DUEÑO ES SU CABECERA Y LA CAJA QUEDA ENTRE ELLA Y EL CUERPO
        ((Pane) owner.getChildren().getFirst().lookup(".nx-title-row")).getChildren().add(chip);
        owner.getChildren().add(1, box);
        return owner;
    }

    /** Caja informativa azul con su glifo y un texto que se parte en líneas en lugar de recortarse. */
    public static Label infoBox(final String text) {
        return infoBox(null, text);
    }

    /** Caja informativa con el tono del estado indicado, o azul informativo con null. */
    public static Label infoBox(final State tone, final String text) {
        final Label box = new Label(text, glyph(tone == null || tone == State.NEUTRAL ? I_INFO : stateGlyph(tone), 14));
        box.getStyleClass().add("nx-info-box");
        if (tone != null) surface(box, tone);
        box.setWrapText(true);
        box.setMinHeight(Region.USE_PREF_SIZE);
        box.setMaxWidth(Double.MAX_VALUE);
        return box;
    }

    /** Celda de tabla con icono y líneas apiladas (nombre sobre dirección). El icono nunca se recorta. */
    public static HBox iconCell(String glyph, Node... lines) {
        Label icon = icon(glyph, 18, Tone.ACCENT);
        icon.setMinWidth(Region.USE_PREF_SIZE);
        VBox text = new VBox(1, lines);
        text.setMinWidth(0);
        HBox cell = new HBox(8, icon, text);
        cell.setAlignment(Pos.CENTER_LEFT);
        return cell;
    }

    /** Tabla con encabezado de columnas y filas dinámicas dentro de un desplazamiento horizontal local. */
    public static Table table(TableColumnSpec[] columns) {
        VBox rows = new VBox();
        VBox body = new VBox(headerRow(columns), rows);
        body.setMaxWidth(Double.MAX_VALUE);
        ScrollPane scroll = new ScrollPane(body);
        scroll.setFitToWidth(true);
        scroll.setFitToHeight(true);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        scroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.setMinViewportHeight(0);
        scroll.setMinWidth(0);
        scroll.setMaxWidth(Double.MAX_VALUE);
        scroll.getStyleClass().add("nx-inline-scroll");
        return new Table(scroll, rows);
    }

    /** Crea una fila de tabla donde cada celda se dimensiona por su TableColumnSpec. */
    public static HBox columnRow(boolean rule, TableColumnSpec[] cols, Node... cells) {
        HBox row = new HBox(8);
        row.setAlignment(Pos.CENTER_LEFT);
        row.setPadding(new Insets(rule ? 7 : 4, 4, rule ? 7 : 4, 4));
        if (rule) row.getStyleClass().add("nx-row-rule");
        for (int i = 0; i < cols.length; i++) {
            TableColumnSpec c = cols[i];
            HBox cell = new HBox(cells[i]);
            cell.setAlignment(c.align());
            cell.setMinWidth(c.width());
            cell.setPrefWidth(c.width());
            if (c.grow()) {
                HBox.setHgrow(cell, Priority.ALWAYS);
                if (cells[i] instanceof Region region) {
                    region.setMinWidth(0);
                    region.setMaxWidth(Double.MAX_VALUE);
                }
            } else cell.setMaxWidth(c.width());
            row.getChildren().add(cell);
        }
        return row;
    }

    /** Crea la fila de encabezado de una tabla. */
    public static HBox headerRow(TableColumnSpec[] cols) {
        Node[] cells = new Node[cols.length];
        for (int i = 0; i < cols.length; i++) cells[i] = styled(cols[i].title(), "nx-table-head");
        return columnRow(false, cols, cells);
    }

    /** Aplica N columnas equirrepartidas y elásticas, y vacía la rejilla para que el llamador recoloque. */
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

    // ===================== ESTADOS =====================

    /** Devuelve el glifo del estado. */
    public static String stateGlyph(State s) {
        return switch (s) {
            case GOOD -> I_CHECK_C;
            case BAD -> I_X_C;
            case AMBER -> I_WARN;
            case NEUTRAL -> I_MORE;
            case DISABLED -> I_BAN;
        };
    }

    /** Devuelve la clase CSS de texto del estado. */
    public static String stateClass(State s) {
        return Tone.of(s).style;
    }

    /** Devuelve la clase CSS de superficie del estado. */
    public static String stateSurfaceClass(State state) {
        return switch (state) {
            case GOOD -> "nx-state-good";
            case BAD -> "nx-state-bad";
            case AMBER -> "nx-state-warn";
            case NEUTRAL -> "nx-state-neutral";
            case DISABLED -> "nx-state-disabled";
        };
    }

    /** Aplica el fondo y el borde semánticos del estado a una píldora o fila. */
    public static void surface(Styleable node, State state) {
        swap(node, stateSurfaceClass(state), "nx-state-good", "nx-state-warn", "nx-state-bad", "nx-state-neutral", "nx-state-disabled");
    }

    /** Aplica el color de texto o glifo según el estado. */
    public static void tint(Styleable node, State state) {
        swap(node, stateClass(state), "nx-good", "nx-warn", "nx-bad", "nx-neutral", "nx-tone-subtle");
    }

    /** Aplica el fondo y el borde de una tarjeta según el estado de lo que muestra. */
    public static void boxState(Region box, State state) {
        // UN NODO RETENIDO GUARDA EL ESTADO QUE PIDE SU DUEÑO Y SIGUE GRIS HASTA QUE SU PRERREQUISITO SE LIBERE
        if (box.hasProperties() && box.getProperties().get(HELD) instanceof Held held) {
            held.box = state;
            return;
        }
        swap(box, boxClass(state), "nx-box-good", "nx-box-warn", "nx-box-bad", "nx-box-neutral", "nx-box-disabled");
    }

    /**
     * Pinta en gris una tarjeta o píldora cuyo prerrequisito falló, con el motivo como tooltip. Mientras está retenida,
     * boxState y tip guardan lo que pide su dueño y null la libera con ese estado y ese tooltip.
     */
    public static void hold(final Region node, final String reason) {
        Held held = node.hasProperties() && node.getProperties().get(HELD) instanceof Held current ? current : null;
        if (reason == null) {
            if (held == null) return;
            node.getProperties().remove(HELD);
            node.getStyleClass().remove("nx-box-disabled");
            if (held.box != null) boxState(node, held.box);
            if (held.tip != null) install(node, held.tip);
            else if (node instanceof Control control) control.setTooltip(null);
            else if (node.getProperties().remove(TIP) instanceof Tooltip tooltip) {
                Tooltip.uninstall(node, tooltip);
                node.setAccessibleText(null);
            }
            return;
        }
        if (held == null) {
            // EL ESTADO PROPIO SALE DE SU CLASE nx-box-*. UNA PILDORA SIN ELLA SOLO RECIBE LA CLASE GRIS Y LA SUELTA AL LIBERARSE
            State box = null;
            for (final State state: State.values())
                if (node.getStyleClass().contains(boxClass(state))) box = state;
            final Tooltip current = node instanceof Control control ? control.getTooltip() : (Tooltip) node.getProperties().get(TIP);
            held = new Held(box, current == null ? null : current.getText());
            if (box != null) swap(node, "nx-box-disabled", "nx-box-good", "nx-box-warn", "nx-box-bad", "nx-box-neutral");
            else node.getStyleClass().add("nx-box-disabled");
            node.getProperties().put(HELD, held);
        }
        install(node, reason);
    }

    private static String boxClass(final State state) {
        return switch (state) {
            case GOOD -> "nx-box-good";
            case BAD -> "nx-box-bad";
            case AMBER -> "nx-box-warn";
            case NEUTRAL -> "nx-box-neutral";
            case DISABLED -> "nx-box-disabled";
        };
    }

    // DEJA SOLO wanted DE SU FAMILIA. SIN CAMBIO REAL NO TOCA LA LISTA Y JAVAFX NO REAPLICA CSS
    private static void swap(Styleable node, String wanted, String... family) {
        List<String> classes = node.getStyleClass();
        for (String style: family) if (!style.equals(wanted)) classes.remove(style);
        if (!classes.contains(wanted)) classes.add(wanted);
    }

    /** Aplica el estado a un badge. */
    public static void badgeState(Region badge, State state) {
        if (!badge.getStyleClass().contains("nx-state-badge")) badge.getStyleClass().add("nx-state-badge");
        surface(badge, state);
        if (badge instanceof Label label) tint(label, state);
    }

    /** Crea el glifo de estado de 18 px con su tooltip. */
    public static Label statusIcon(State state, String message) {
        return statusIcon(state, message, 18);
    }

    /** Glifo de estado con su tooltip. Por debajo de 18 px ocupa la caja compacta de 18 × 18 de las filas clave-valor. */
    public static Label statusIcon(State state, String message, double size) {
        Label icon = glyph(stateGlyph(state), size);
        icon.getStyleClass().addAll(size < 18 ? "nx-status-glyph-sm" : "nx-status-glyph", stateClass(state), stateSurfaceClass(state));
        return tip(icon, message);
    }

    /** Crea una fila de veredicto con glifo de 12 px. */
    public static VerdictRow verdictRow() {
        return verdictRow(12);
    }

    /** Píldora de veredicto con su glifo al tamaño indicado, mayor en las de cabecera que solo muestran el glifo. */
    public static VerdictRow verdictRow(final double glyphSize) {
        Label g = glyph(stateGlyph(State.NEUTRAL), glyphSize);
        Label v = styled("Sin medir", "nx-verdict-val");
        HBox box = new HBox(6, g, v);
        box.setAlignment(Pos.CENTER_LEFT);
        box.setMaxSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
        box.getStyleClass().add("nx-state-badge");
        StatePill p = new StatePill(box, g, g, v);
        p.set(State.NEUTRAL, "Sin medir");
        return new VerdictRow(p, v);
    }

    /** Fija el texto, el estado y el tooltip de una línea de veredicto en una sola llamada. */
    public static void updateVerdict(VerdictRow ln, State st, String text, String tip) {
        ln.value().setText(text);
        ln.pill().set(st, tip);
    }

    /** Crea una píldora de estado inmutable con glifo, texto y detalle en tooltip. */
    public static Region pill(State state, String text, String tip) {
        VerdictRow line = verdictRow();
        updateVerdict(line, state, text, tip);
        return line.pill().node;
    }

    // TIPOS DE COMPONENTES Y ESTADO INTERNO
    private record PopupState(Map<Node, Boolean> disabled, List<StackPane> layers, Node focus) {}

    // ESTADO Y TOOLTIP PROPIOS DE UN NODO RETENIDO EN GRIS. SU DUEÑO LOS SIGUE ACTUALIZANDO MIENTRAS DURA LA RETENCION
    private static final class Held {
        private State box;
        private String tip;

        private Held(final State box, final String tip) {
            this.box = box;
            this.tip = tip;
        }
    }

    /** Panel de un diálogo con la acción que lo cierra. */
    public record Dialog(VBox panel, Runnable dismiss) {}

    /** Detalle que abre una píldora clicable: icono, título, subtítulo, cuerpo y tamaño del diálogo. */
    public record Detail(String glyph, String title, String subtitle, Region body, double width, double height) {}

    /** Tabla con su desplazamiento y el contenedor de filas. */
    public record Table(ScrollPane node, VBox rows) {
        /** Permite desplazar las filas en vertical dentro de una altura fija. */
        public Table vertical(double height) {
            node.setFitToHeight(false);
            node.setVbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
            node.setPrefHeight(height);
            node.setMaxHeight(height);
            return this;
        }
    }

    /** Tonos de texto e iconos, cada uno una clase CSS que lee su token y nunca un color en línea. */
    public enum Tone {
        TEXT("nx-tone-text"), SOFT("nx-tone-soft"), MUTED("nx-neutral"), SUBTLE("nx-tone-subtle"),
        ACCENT("nx-tone-accent"), INFO("nx-tone-info"), GOOD("nx-good"), WARN("nx-warn"), BAD("nx-bad");

        private final String style;

        Tone(String style) {
            this.style = style;
        }

        /** Devuelve el tono que corresponde al estado. */
        public static Tone of(State state) {
            return switch (state) {
                case GOOD -> GOOD;
                case AMBER -> WARN;
                case BAD -> BAD;
                case NEUTRAL -> MUTED;
                case DISABLED -> SUBTLE;
            };
        }
    }

    /** Variantes de color de una insignia. */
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

    /** Columna de tabla con título, ancho base, alineación y reparto del espacio sobrante. */
    public record TableColumnSpec(String title, double width, Pos align, boolean grow) {}

    /** Combina glifo, color y descripción para no comunicar el estado solo con color. */
    public static final class StatePill {
        public final Region node;
        private final Label glyph;
        private final Label[] tinted;
        private State state;

        /** Crea una píldora de estado sobre el nodo, con su glifo y las etiquetas que se tiñen. */
        public StatePill(Region node, Label glyph, Label... tinted) {
            this.node = node;
            this.glyph = glyph;
            this.tinted = tinted;
            glyph.getStyleClass().add("nx-status-glyph");
        }

        /** Fija el estado de la píldora con el glifo del estado y el tooltip. */
        public void set(State st, String tipText) {
            set(st, stateGlyph(st), tipText);
        }

        /** Fija el estado con un glifo propio, por ejemplo el de un resultado informativo ya medido. */
        public void set(final State st, final String mark, final String tipText) {
            // EL COLOR SOLO INVALIDA CSS CUANDO CAMBIA EL ESTADO Y EL GLIFO IGUAL NO DISPARA NADA
            if (state != st) {
                state = st;
                surface(node, st);
                for (Label label: tinted) tint(label, st);
            }
            glyph.setText(mark);
            tip(node, tipText);
        }
    }

    /** Fila de veredicto con su píldora de estado y su valor. */
    public record VerdictRow(StatePill pill, Label value) {}

    /** Selector segmentado: un botón por opción y siempre uno activo. Solo la selección del usuario avisa. */
    public static final class Segmented<T> {
        private final HBox node = new HBox();
        private final ToggleGroup group = new ToggleGroup();
        private T value;

        private Segmented(List<T> options, Function<T, String> label, Function<T, String> glyph, Function<T, Node> marker,
                          T selected, Consumer<T> onSelect) {
            node.getStyleClass().add("nx-seg");
            // LOS ICONOS NUNCA SE COMPRIMEN: EL SELECTOR CONSERVA SU TAMAÑO AUNQUE SUS VECINOS CREZCAN
            if (glyph != null) {
                node.getStyleClass().add("nx-seg-icons");
                node.setMinSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
                node.setMaxSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
            }
            for (T option: options) {
                ToggleButton button = new ToggleButton();
                if (glyph == null) {
                    button.setText(label.apply(option));
                    if (marker != null) {
                        button.setGraphic(marker.apply(option));
                        button.setContentDisplay(ContentDisplay.LEFT);
                    }
                    button.setMaxWidth(Double.MAX_VALUE);
                    HBox.setHgrow(button, Priority.ALWAYS);
                } else {
                    button.setGraphic(glyph(glyph.apply(option), 15));
                    button.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
                    tip(button, label.apply(option));
                }
                button.setUserData(option);
                button.setToggleGroup(group);
                node.getChildren().add(button);
            }
            // PULSAR EL BOTON ACTIVO LO DESMARCARIA: SE REMARCA SIN VOLVER A AVISAR. SOLO LA OPCION ACTIVA RECIBE EL
            // FOCO CON TAB, COMO UN GRUPO DE RADIO: LAS FLECHAS CAMBIAN DE OPCION Y ESPACIO LA ACTIVA
            group.selectedToggleProperty().addListener((observable, before, now) -> {
                if (now == null) {
                    before.setSelected(true);
                    return;
                }
                for (Toggle toggle: group.getToggles()) ((ToggleButton) toggle).setFocusTraversable(toggle == now);
                @SuppressWarnings("unchecked") T chosen = (T) now.getUserData();
                if (chosen == value) return;
                value = chosen;
                onSelect.accept(chosen);
            });
            select(selected);
            node.addEventFilter(KeyEvent.KEY_PRESSED, event -> {
                int step = switch (event.getCode()) {
                    case LEFT, UP -> -1;
                    case RIGHT, DOWN -> 1;
                    default -> 0;
                };
                if (step == 0) return;
                event.consume();
                List<Toggle> toggles = group.getToggles();
                int at = toggles.indexOf(group.getSelectedToggle());
                // SALTA LAS OPCIONES DESHABILITADAS Y DA LA VUELTA AL LLEGAR A UN EXTREMO
                for (int moved = 1; moved < toggles.size(); moved++) {
                    ToggleButton next = (ToggleButton) toggles.get(Math.floorMod(at + step * moved, toggles.size()));
                    if (next.isDisabled()) continue;
                    next.setSelected(true);
                    next.requestFocus();
                    return;
                }
            });
        }

        /** Devuelve el nodo del selector. */
        public HBox node() {
            return node;
        }

        /** Devuelve la opción seleccionada. */
        public T value() {
            return value;
        }

        /** Marca la opción sin avisar. El llamador ya conoce el cambio. */
        public void select(T option) {
            value = option;
            button(option).setSelected(true);
        }

        /** Devuelve el botón de la opción. */
        public ToggleButton button(T option) {
            for (Toggle toggle: group.getToggles()) if (toggle.getUserData() == option) return (ToggleButton) toggle;
            throw new IllegalArgumentException("Missing option: " + option);
        }
    }

    /** Rejilla de tarjetas que elige sus columnas por ancho y solo recoloca al cruzar un umbral. */
    public static final class ResponsiveGrid {
        private final GridPane grid;
        private final Node[] cells;
        private final List<Layout> layouts = new ArrayList<>();
        private Layout shown;

        /** Crea una rejilla responsiva sobre las celdas dadas. */
        public ResponsiveGrid(GridPane grid, Node... cells) {
            this.grid = grid;
            this.cells = cells;
            grid.setMinWidth(0);
        }

        /** Rejilla de tarjetas con la separación compartida de la aplicación. */
        public static ResponsiveGrid cards(Node... cells) {
            GridPane grid = new GridPane();
            grid.getStyleClass().add("nx-grid");
            return new ResponsiveGrid(grid, cells);
        }

        /** Disposición desde minWidth. Spans lleva columna, fila, ancho y alto por celda, o nada para llenar por filas. */
        public ResponsiveGrid layout(double minWidth, int columns, int... spans) {
            layouts.add(new Layout(minWidth, columns, spans));
            return this;
        }

        /** Devuelve la rejilla. */
        public GridPane node() {
            return grid;
        }

        /** Reacomoda las celdas según el ancho disponible. */
        public void reflow(double width) {
            Layout next = layouts.getLast();
            for (Layout layout: layouts) if (width >= layout.minWidth()) {
                next = layout;
                break;
            }
            if (next == shown) return;
            shown = next;
            applyGridColumns(grid, next.columns());
            for (int i = 0; i < cells.length; i++) {
                int[] s = next.spans();
                // LA EXTENSION SE FIJA SIEMPRE: UNA CELDA QUE OCUPABA DOS COLUMNAS NO DEBE CREAR UNA COLUMNA FANTASMA
                if (s.length == 0) grid.add(cells[i], i % next.columns(), i / next.columns(), 1, 1);
                else grid.add(cells[i], s[4 * i], s[4 * i + 1], s[4 * i + 2], s[4 * i + 3]);
            }
        }

        private record Layout(double minWidth, int columns, int[] spans) {}
    }

    @FunctionalInterface
    /** Destino de los avisos de estado de las píldoras. */
    public interface NoticeSink {
        /** Actualiza el aviso con el id dado, y measured indica si ya hay medición. */
        void update(String id, String title, State state, boolean measured, Node target);

        /** Publica el aviso con un resumen corto para el árbol de pruebas. Por defecto lo descarta. */
        default void update(String id, String title, State state, boolean measured, Node target, String summary) {
            update(id, title, state, measured, target);
        }
    }
}
