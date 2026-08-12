package com.nexus.diagnosis.ui;

import com.nexus.diagnosis.net.DeviceKind;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.text.Font;

/**
 * Fabrica de nodos con el lenguaje visual Fluent/WinUI 3: tarjetas, iconos MDL2, tags y etiquetas.
 * Centraliza los glifos de Segoe MDL2 Assets y los tonos que no viven en la rampa del tema.
 */
final class Fluent {
    // TIPOGRAFIAS DEL SISTEMA: FLUENT AUTENTICO SIN EMPAQUETAR BINARIOS
    static final String MONO_FONT = "Consolas";
    static final String ICON_FONT = "Segoe MDL2 Assets";

    // TONOS SEMANTICOS FUERA DE LA RAMPA
    static final String GREEN = "#7fd39a";
    static final String AMBER = "#e0c47f";
    static final String RED = "#e0857f";
    static final String PURPLE = "#a78bfa";
    static final String ACCENT = "#3a96dd";
    static final String ACCENT_200 = "#a9daf9";
    static final String ACCENT_300 = "#7cc4f1";
    static final String TEXT = "#e9e9ed";
    static final String N300 = "#cfd3e5";
    static final String N400 = "#b2b6ca";
    static final String N500 = "#9397ab";
    static final String N600 = "#75798c";
    static final String N700 = "#595d6c";

    // GLIFOS SEGOE MDL2 ASSETS (CODEPOINTS OFICIALES DE MICROSOFT)
    static final String I_SETTING = "", I_REFRESH = "", I_GLOBE = "",
            I_WIFI = "", I_NETWORK = "", I_CITY = "", I_LOCK = "",
            I_UNLOCK = "", I_SHIELD = "", I_HEART = "", I_ROUTE = "",
            I_SPEED = "", I_CHECK_C = "", I_X_C = "", I_WARN = "",
            I_CERT = "", I_UP = "", I_DOWN = "", I_DEVICES = "",
            I_LAPTOP = "", I_PHONE = "", I_PC = "", I_TV = "",
            I_PRINT = "", I_CONSOLE = "", I_SPEAKER = "", I_BULB = "",
            I_VIDEO = "", I_ROBOT = "", I_HDD = "", I_BACK = "",
            I_ADD = "", I_DELETE = "", I_CHECK = "", I_STREAM = "";

    private Fluent() {}

    // ICONO MDL2 CON TAMANO Y COLOR
    static Label icon(String glyph, double size, String color) {
        Label l = new Label(glyph);
        l.setFont(Font.font(ICON_FONT, size));
        l.setStyle("-fx-text-fill: " + color + ";");
        return l;
    }

    // CHIP CUADRADO 32x32 DEL ENCABEZADO DE TARJETA
    static StackPane iconChip(String glyph) {
        StackPane chip = new StackPane(icon(glyph, 17, ACCENT_300));
        chip.getStyleClass().add("icon-chip");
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
        t.getStyleClass().add("value-field");
        t.setStyle("-fx-font-family: '" + MONO_FONT + "'; -fx-font-size: " + size + "px; -fx-text-fill: " + color + ";");
        t.setPrefColumnCount(Math.max(1, text.length()));
        return t;
    }

    // TAG PILDORA
    static Label tag(String text, String variant) {
        Label l = new Label(text);
        l.getStyleClass().addAll("tag", variant);
        return l;
    }

    // BADGE: PILDORA PEQUEÑA CON BORDE DE COLOR (CGNAT, NAT DE OPERADOR, ETC.)
    static Label badge(String text, String color) {
        Label l = new Label(text);
        l.setStyle("-fx-font-size: 9.5px; -fx-font-family: 'Segoe UI Semibold'; -fx-text-fill: " + color
                + "; -fx-border-color: " + color + "; -fx-border-radius: 4; -fx-padding: 0 5 0 5;");
        return l;
    }

    // ICONO SEGUN EL TIPO DE DISPOSITIVO DETECTADO POR LA HEURISTICA DeviceKind
    static String glyphFor(DeviceKind kind) {
        return switch (kind) {
            case ROUTER -> I_NETWORK;
            case LAPTOP -> I_LAPTOP;
            case DESKTOP -> I_PC;
            case PHONE -> I_PHONE;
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
        v.getStyleClass().add("card");
        return v;
    }

    // ENCABEZADO DE TARJETA: CHIP + TITULO/SUBTITULO + ACCESORIO OPCIONAL A LA DERECHA
    static HBox cardHead(String glyph, String title, String sub, Region trailing) {
        VBox texts = new VBox(styled(title, "card-title"));
        if (sub != null) texts.getChildren().add(styled(sub, "sub"));
        HBox.setHgrow(texts, Priority.ALWAYS);
        HBox head = new HBox(10, iconChip(glyph), texts);
        head.setAlignment(Pos.CENTER_LEFT);
        if (trailing != null) head.getChildren().add(trailing);
        return head;
    }

    // ESPACIADOR ELASTICO HORIZONTAL
    static Region hgrow() {
        Region r = new Region();
        HBox.setHgrow(r, Priority.ALWAYS);
        return r;
    }
}
