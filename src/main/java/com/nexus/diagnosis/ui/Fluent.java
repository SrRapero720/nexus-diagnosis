package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.net.DeviceKind;
import javafx.animation.PauseTransition;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;
import javafx.util.Duration;

/**
 * Fabrica de nodos con el lenguaje visual Fluent/WinUI 3: tarjetas, iconos MDL2, tags y etiquetas.
 * Es la fuente unica de la paleta: expone cada color como constante y como token {@code -nx-*} via {@link #tokens()}.
 */
final class Fluent {
    // TIPOGRAFIAS DEL SISTEMA: FLUENT AUTENTICO SIN EMPAQUETAR BINARIOS
    static final String MONO_FONT = "Consolas";
    static final String ICON_FONT = "Segoe MDL2 Assets";

    // ESCALA TIPOGRAFICA (ARGUMENTOS Java DE TAMANO): LOS MISMOS NUMEROS VIVEN EN LAS CLASES nx-* DE nexus.css
    static final double SCALE_VALUE = 13;   // VALORES PRINCIPALES: NOMBRES, IPs, UNIDADES
    static final double SCALE_LABEL = 12;   // VALORES SECUNDARIOS Y ETIQUETAS
    static final double SCALE_TAG = 11;     // TAGS, PIES DE ESTADISTICA Y PILDORAS DE TEXTO
    static final double SCALE_MICRO = 10.5; // NOTAS DIMINUTAS (LECTURA CENTRAL DEL VELOCIMETRO, SUBTEXTO MONO)

    // ===================== PALETA (FUENTE UNICA) =====================
    // BASE
    static final String BG = "#161826";
    static final String SURFACE = "#232532";
    static final String CARD = "#222431";
    static final String TEXT = "#e9e9ed";
    // RAMPA NEUTRA
    static final String N100 = "#f3f5fe";
    static final String N300 = "#cfd3e5";
    static final String N400 = "#b2b6ca";
    static final String N500 = "#9397ab";
    static final String N600 = "#75798c";
    static final String N700 = "#595d6c";
    static final String N800 = "#3f424d";
    static final String N900 = "#292b31";
    // ACENTO AZUL FLUENT
    static final String ACCENT = "#3a96dd";
    static final String ACCENT_200 = "#a9daf9";
    static final String ACCENT_300 = "#7cc4f1";
    static final String ACCENT_400 = "#58aee8";
    static final String ACCENT_600 = "#2a6fb0";
    static final String ACCENT_700 = "#21567f";
    static final String ACCENT_800 = "#1a4160";
    static final String ACCENT_900 = "#152f45";
    // SEMANTICOS FUERA DE LA RAMPA
    static final String GREEN = "#7fd39a";
    static final String AMBER = "#e0c47f";
    static final String RED = "#e0857f";
    static final String PURPLE = "#a78bfa";
    // SUPERFICIES DECORATIVAS DE UN SOLO USO (GRADIENTES, RELLENOS Y PILDORAS)
    static final String BG_1 = "#1a2230";
    static final String BG_2 = "#141824";
    static final String BG_3 = "#12151f";
    static final String TITLE_1 = "#232634";
    static final String TITLE_2 = "#1a1e29";
    static final String BTN = "#262a38";
    static final String RULE = "#2b2d3a";
    static final String INK = "#0b1a26";
    static final String TAB_ACTIVE = "#1c2b3a";
    static final String TAB_IDLE = "#20222e";
    // TRIO DEL DEGRADADO DE SUBIDA DEL VELOCIMETRO (SOLO CANVAS)
    static final String UP_0 = "#5f50b8";
    static final String UP_1 = "#9184d9";
    static final String UP_2 = "#cfc8f0";

    // COLORES PRECALCULADOS PARA CANVAS (Sparkline, Gauge): EVITAN REPARSEAR HEX POR FOTOGRAMA
    static final Color C_ACCENT = Color.web(ACCENT);
    static final Color C_ACCENT_200 = Color.web(ACCENT_200);
    static final Color C_ACCENT_300 = Color.web(ACCENT_300);
    static final Color C_ACCENT_600 = Color.web(ACCENT_600);
    static final Color C_GREEN = Color.web(GREEN);
    static final Color C_AMBER = Color.web(AMBER);
    static final Color C_PURPLE = Color.web(PURPLE);
    static final Color C_N500 = Color.web(N500);
    static final Color C_N800 = Color.web(N800);
    static final Color C_SURFACE = Color.web(SURFACE);
    static final Color C_UP_0 = Color.web(UP_0);
    static final Color C_UP_1 = Color.web(UP_1);
    static final Color C_UP_2 = Color.web(UP_2);

    // GLIFOS SEGOE MDL2 ASSETS (CODEPOINTS OFICIALES DE MICROSOFT)
    static final String I_SETTING = "", I_REFRESH = "", I_GLOBE = "",
            I_NETWORK = "", I_CITY = "",
            I_UNLOCK = "", I_SHIELD = "", I_HEART = "", I_ROUTE = "",
            I_SPEED = "", I_CHECK_C = "", I_X_C = "", I_WARN = "",
            I_CERT = "", I_UP = "", I_DOWN = "", I_DEVICES = "",
            I_LAPTOP = "", I_PHONE = "", I_PC = "", I_TV = "",
            I_PRINT = "", I_CONSOLE = "", I_SPEAKER = "", I_BULB = "",
            I_VIDEO = "", I_HDD = "", I_BACK = "", I_WATCH = "",
            I_ADD = "", I_DELETE = "", I_CHECK = "", I_STREAM = "";

    // GLIFO EXTRA: TRES PUNTOS "MORE" (U+E712) PARA EL ESTADO NEUTRO "SIN SONDEAR" DE LAS PILDORAS
    static final String I_MORE = "";

    // GLIFO WIFI (U+E701) PARA LA TARJETA DE RADIO INALAMBRICO
    static final String I_WIFI = "";

    // GLIFO SAVE (U+E74E) PARA EL BOTON DE EXPORTAR EL REPORTE EN PDF
    static final String I_SAVE = "";

    private Fluent() {}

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

    // GLIFO MDL2 SIN COLOR INLINE: EL TONO LO FIJA UNA CLASE CSS DE ESTADO (PILDORAS CONMUTABLES)
    static Label mdl2(String glyph, double size) {
        Label l = new Label(glyph);
        l.setFont(Font.font(ICON_FONT, size));
        return l;
    }

    // ICONO MDL2 CON TAMANO Y COLOR INLINE
    static Label icon(String glyph, double size, String color) {
        Label l = mdl2(glyph, size);
        l.setStyle("-fx-text-fill: " + color + ";");
        return l;
    }

    // CHIP CUADRADO 32x32 DEL ENCABEZADO DE TARJETA
    static StackPane iconChip(String glyph) {
        StackPane chip = new StackPane(icon(glyph, 17, ACCENT_300));
        chip.getStyleClass().add("nx-icon-chip");
        return chip;
    }

    // ETIQUETA CON CLASE DE ESTILO
    static Label styled(String text, String styleClass) {
        Label l = new Label(text);
        l.getStyleClass().add(styleClass);
        return l;
    }

    // ETIQUETA MONOESPACIADA (IPs, MAC)
    static Label mono(String text, double size, String color) {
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
    static Label tag(String text, String variant) {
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
    static VBox card(double spacing, Region... children) {
        VBox v = new VBox(spacing, children);
        v.getStyleClass().add("nx-card");
        return v;
    }

    // ESPACIADOR ELASTICO HORIZONTAL
    static Region hgrow() {
        Region r = new Region();
        HBox.setHgrow(r, Priority.ALWAYS);
        return r;
    }
}
