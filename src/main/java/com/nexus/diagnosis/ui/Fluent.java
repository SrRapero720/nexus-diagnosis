package com.nexus.diagnosis.ui;

import java.io.IOException;
import java.io.InputStream;

import com.nexus.diagnosis.net.DeviceKind;
import com.nexus.diagnosis.report.State;
import javafx.animation.PauseTransition;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;
import javafx.util.Duration;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Fabrica de nodos con el lenguaje visual Fluent/WinUI 3: tarjetas, iconos Fluent, tags y etiquetas.
 * Es la fuente unica de la paleta: expone cada color como constante y como token {@code -nx-*} via {@link #tokens()}.
 */
public final class Fluent {
    private static final Marker IT = MarkerManager.getMarker(Fluent.class.getSimpleName());
    private static final String ICON_RESOURCE = "/fonts/FluentSystemIcons-Filled.ttf";

    // TIPOGRAFIAS: TEXTO DEL SISTEMA E ICONOS FLUENT FILLED EMPAQUETADOS
    static final String MONO_FONT = "Consolas";
    static final String ICON_FONT = iconFamily();

    // ESCALA TIPOGRAFICA (ARGUMENTOS Java DE TAMANO): LOS MISMOS NUMEROS VIVEN EN LAS CLASES nx-* DE nexus.css
    public static final double SCALE_VALUE = 13;   // VALORES PRINCIPALES: NOMBRES, IPs, UNIDADES
    static final double SCALE_LABEL = 12;   // VALORES SECUNDARIOS Y ETIQUETAS
    public static final double SCALE_TAG = 11;     // TAGS, PIES DE ESTADISTICA Y PILDORAS DE TEXTO
    static final double SCALE_MICRO = 10.5; // NOTAS DIMINUTAS (LECTURA CENTRAL DEL VELOCIMETRO, SUBTEXTO MONO)

    // ===================== PALETA (FUENTE UNICA) =====================
    // BASE
    static final String BG = "#161826";
    static final String SURFACE = "#232532";
    static final String CARD = "#222431";
    public static final String TEXT = "#e9e9ed";
    // RAMPA NEUTRA
    static final String N100 = "#f3f5fe";
    static final String N300 = "#cfd3e5";
    public static final String N400 = "#b2b6ca";
    public static final String N500 = "#9397ab";
    static final String N600 = "#75798c";
    static final String N700 = "#595d6c";
    static final String N800 = "#3f424d";
    static final String N900 = "#292b31";
    // ACENTO AZUL FLUENT
    static final String ACCENT = "#3a96dd";
    static final String ACCENT_200 = "#a9daf9";
    public static final String ACCENT_300 = "#7cc4f1";
    static final String ACCENT_400 = "#58aee8";
    static final String ACCENT_600 = "#2a6fb0";
    static final String ACCENT_700 = "#21567f";
    static final String ACCENT_800 = "#1a4160";
    static final String ACCENT_900 = "#152f45";
    // SEMANTICOS FUERA DE LA RAMPA
    static final String GREEN = "#7fd39a";
    static final String AMBER = "#e0c47f";
    public static final String RED = "#e0857f";
    static final String PURPLE = "#a78bfa";
    // SUPERFICIES DECORATIVAS DE UN SOLO USO (GRADIENTES, RELLENOS Y PILDORAS)
    static final String BG_1 = "#1a2230";
    static final String BG_2 = "#141824";
    static final String BG_3 = "#12151f";
    static final String TITLE_1 = "#232634";
    static final String TITLE_2 = "#1a1e29";
    static final String BTN = "#262a38";
    static final String RULE = "#2b2d3a";
    public static final String INK = "#0b1a26";
    static final String TAB_ACTIVE = "#1c2b3a";
    static final String TAB_IDLE = "#20222e";
    // TRIO DEL DEGRADADO DE SUBIDA DEL VELOCIMETRO (SOLO CANVAS)
    static final String UP_0 = "#5f50b8";
    static final String UP_1 = "#9184d9";
    static final String UP_2 = "#cfc8f0";

    // COLORES PRECALCULADOS PARA CANVAS (Sparkline, Gauge): EVITAN REPARSEAR HEX POR FOTOGRAMA
    public static final Color C_ACCENT = Color.web(ACCENT);
    static final Color C_ACCENT_200 = Color.web(ACCENT_200);
    static final Color C_ACCENT_300 = Color.web(ACCENT_300);
    static final Color C_ACCENT_600 = Color.web(ACCENT_600);
    public static final Color C_GREEN = Color.web(GREEN);
    public static final Color C_AMBER = Color.web(AMBER);
    static final Color C_PURPLE = Color.web(PURPLE);
    static final Color C_N500 = Color.web(N500);
    public static final Color C_N800 = Color.web(N800);
    static final Color C_SURFACE = Color.web(SURFACE);
    static final Color C_UP_0 = Color.web(UP_0);
    static final Color C_UP_1 = Color.web(UP_1);
    static final Color C_UP_2 = Color.web(UP_2);

    // GLIFOS DE FluentSystemIcons-Filled.ttf (MICROSOFT, MIT); UN SOLO PUNTO DE EMISION PARA TODA LA UI
    public static final String I_SETTING = "\uF6B2", I_REFRESH = "\uF13D", I_GLOBE = "\uF45E",
            I_NETWORK = "\uE872", I_CITY = "\uE21F",
            I_UNLOCK = "\uE7A3", I_SHIELD = "\uF6C7", I_HEART = "\uF47D", I_ROUTE = "\uF365",
            I_SPEED = "\uF4D1", I_CHECK_C = "\uF298", I_X_C = "\uF36D", I_WARN = "\uF881",
            I_CERT = "\uF27E", I_UP = "\uF19B", I_DOWN = "\uF148", I_DEVICES = "\uF875",
            I_LAPTOP = "\uF4CD", I_PHONE = "\uF5EA", I_PC = "\uF359", I_TV = "\uEDC2",
            I_PRINT = "\uF634", I_CONSOLE = "\uEE6F", I_SPEAKER = "\uEB4B", I_BULB = "\uF4E0",
            I_VIDEO = "\uF864", I_HDD = "\uE6F0", I_BACK = "\uF15B", I_WATCH = "\uF78D",
            I_ADD = "\uF109", I_DELETE = "\uF34C", I_CHECK = "\uF294", I_STREAM = "\uEBBE";

    static final String I_MORE = "\uE832";
    static final String I_WIFI = "\uF8CA";
    public static final String I_SAVE = "\uF689";

    private Fluent() {}

    private static String iconFamily() {
        try (InputStream in = Fluent.class.getResourceAsStream(ICON_RESOURCE)) {
            if (in == null) throw new IOException("recurso ausente");
            Font loaded = Font.loadFont(in, 16);
            if (loaded == null) throw new IOException("JavaFX rechazo la fuente");
            return loaded.getFamily();
        } catch (IOException | RuntimeException e) {
            LOGGER.error(IT, "No se pudo cargar la fuente de iconos obligatoria {}", ICON_RESOURCE, e);
            throw new IllegalStateException("No se pudo cargar la fuente de iconos", e);
        }
    }

    // BLOQUE DE ESTILO INLINE CON LA PALETA COMO COLORES BUSCABLES -nx-*; SE APLICA UNA VEZ A LA RAIZ
    private static final String TOKENS = buildTokens();

    static String tokens() {
        return TOKENS;
    }

    private static String buildTokens() {
        StringBuilder b = new StringBuilder(720);
        tok(b, "bg", BG); tok(b, "surface", SURFACE); tok(b, "card", CARD); tok(b, "text", TEXT);
        tok(b, "n100", N100); tok(b, "n300", N300); tok(b, "n400", N400);
        tok(b, "n500", N500); tok(b, "n600", N600); tok(b, "n700", N700); tok(b, "n800", N800); tok(b, "n900", N900);
        tok(b, "accent", ACCENT); tok(b, "accent-200", ACCENT_200);
        tok(b, "accent-300", ACCENT_300); tok(b, "accent-400", ACCENT_400); tok(b, "accent-600", ACCENT_600);
        tok(b, "accent-700", ACCENT_700); tok(b, "accent-800", ACCENT_800); tok(b, "accent-900", ACCENT_900);
        tok(b, "green", GREEN); tok(b, "amber", AMBER); tok(b, "red", RED); tok(b, "purple", PURPLE);
        tok(b, "bg-1", BG_1); tok(b, "bg-2", BG_2); tok(b, "bg-3", BG_3);
        tok(b, "title-1", TITLE_1); tok(b, "title-2", TITLE_2);
        tok(b, "btn", BTN); tok(b, "rule", RULE); tok(b, "ink", INK);
        tok(b, "tab-active", TAB_ACTIVE); tok(b, "tab-idle", TAB_IDLE);
        return b.toString();
    }

    private static void tok(StringBuilder b, String name, String hex) {
        b.append("-nx-").append(name).append(": ").append(hex).append("; ");
    }

    // GLIFO SIN COLOR INLINE: EL TONO LO FIJA UNA CLASE CSS DE ESTADO (PILDORAS CONMUTABLES)
    static Label glyph(String glyph, double size) {
        Label l = new Label(glyph);
        l.setFont(Font.font(ICON_FONT, size));
        return l;
    }

    // ICONO FLUENT CON TAMANO Y COLOR INLINE
    public static Label icon(String glyph, double size, String color) {
        Label l = glyph(glyph, size);
        l.setStyle("-fx-text-fill: " + color + ";");
        return l;
    }

    // CHIP CUADRADO 32x32 DEL ENCABEZADO DE TARJETA
    public static StackPane iconChip(String glyph) {
        StackPane chip = new StackPane(icon(glyph, 18, ACCENT_300));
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
        l.getStyleClass().add("nx-clickable");
        Tooltip.install(l, new Tooltip("Clic para copiar"));
        l.setOnMouseClicked(e -> {
            ClipboardContent cc = new ClipboardContent();
            cc.putString(text);
            Clipboard.getSystemClipboard().setContent(cc);
            l.setText("Copiado");
            PauseTransition restore = new PauseTransition(Duration.seconds(1));
            restore.setOnFinished(ev -> l.setText(text));
            restore.play();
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
    static Label badge(String text) {
        Label l = new Label(text);
        l.getStyleClass().add("nx-badge");
        return l;
    }

    // ICONO SEGUN EL TIPO DE DISPOSITIVO DETECTADO POR LA HEURISTICA DeviceKind
    static String glyphFor(DeviceKind kind) {
        return switch (kind) {
            case ROUTER -> I_NETWORK;
            case LAPTOP -> I_LAPTOP;
            case DESKTOP -> I_PC;
            case PHONE -> I_PHONE;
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
        return v;
    }

    // ESPACIADOR ELASTICO HORIZONTAL
    public static Region hgrow() {
        Region r = new Region();
        HBox.setHgrow(r, Priority.ALWAYS);
        return r;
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
            Tooltip.install(node, tip);
        }

        void set(State st, String tipText) {
            glyph.setText(stateGlyph(st));
            String cls = stateClass(st);
            for (Label l: tinted) {
                l.getStyleClass().removeAll("nx-good", "nx-bad", "nx-warn", "nx-neutral");
                l.getStyleClass().add(cls);
            }
            tip.setText(tipText);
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

    static VLine vline() {
        Label g = glyph(stateGlyph(State.NEUTRAL), 16);
        Label v = styled("—", "nx-verdict-val");
        HBox box = new HBox(6, g, v);
        box.setAlignment(Pos.CENTER_LEFT);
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
    static HBox head(String glyph, String title, Label sub, Node trailing) {
        VBox texts = new VBox(styled(title, "nx-card-title"));
        if (sub != null) texts.getChildren().add(sub);
        HBox.setHgrow(texts, Priority.ALWAYS);
        HBox h = new HBox(10, iconChip(glyph), texts);
        h.setAlignment(Pos.CENTER_LEFT);
        if (trailing != null) h.getChildren().add(trailing);
        return h;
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
                if (c.width() > 0) cell.setMinWidth(c.width());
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
