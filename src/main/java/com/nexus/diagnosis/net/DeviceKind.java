package com.nexus.diagnosis.net;

import java.util.Locale;

/**
 * Clasifica un dispositivo de red por su fabricante (OUI) y su hostname para que la UI
 * elija el icono adecuado. Heuristica pura por palabras clave, sin red ni disco.
 */
public enum DeviceKind {
    ROUTER, LAPTOP, DESKTOP, PHONE, TV, PRINTER, CONSOLE, SPEAKER, IOT, NAS, CAMERA, GENERIC;

    // PISTAS FUERTES DE HOSTNAME (EN EL ORDEN DEL ENUM, SIN GENERIC): SE MIRAN ANTES QUE EL FABRICANTE
    // PARA RESOLVER SOLAPES COMO "huawei" (ROUTER O MOVIL) O "sony" (TV O CONSOLA)
    private static final String[][] STRONG_HOST = {
            {"router", "gateway", "-gw", "gw-", "ont", "access-point", "accesspoint", "modem"},
            {"laptop", "notebook", "portatil", "-lt", "macbook", "thinkpad", "xps", "zenbook", "framework"},
            {"desktop", "workstation", "pc-", "-pc", "optiplex", "torre", "sobremesa", "imac", "mac-mini", "macmini"},
            {"iphone", "ipad", "phone", "movil", "android-", "galaxy", "pixel", "huawei-p"},
            {"webos", "androidtv", "firetv", "smart-tv", "bravia", "-tv", "tv-", "appletv", "apple-tv"},
            {"printer", "impresora", "print", "laserjet", "officejet", "deskjet"},
            {"playstation", "ps4", "ps5", "nintendo", "switch", "xbox", "console", "consola", "steamdeck", "steam-deck"},
            {"echo", "alexa", "sonos", "speaker", "altavoz", "homepod", "nest-audio", "google-home"},
            {"esp32", "esp8266", "tuya", "shelly", "sonoff", "tasmota", "bulb", "smart-plug", "sensor", "raspberrypi", "raspberry", "particle", "iot"},
            {"nas", "truenas", "mycloud", "drobo", "asustor"},
            {"camera", "camara", "cam-", "ipcam", "doorbell", "nest-cam"},
    };

    // FABRICANTES REALES + RESTO DE PISTAS: SEGUNDA PASADA SOBRE FABRICANTE+HOSTNAME, MENOS ESPECIFICA
    private static final String[][] GENERAL = {
            {"tp-link", "tplink", "asus", "netgear", "ubiquiti", "unifi", "mikrotik", "huawei", "zte", "fritz", "avm",
                    "cisco", "ruckus", "aruba", "d-link", "dlink", "tenda", "technicolor", "arris", "sagemcom", "nokia", "calix", "router"},
            {"laptop", "notebook", "macbook", "thinkpad", "xps", "framework", "zenbook", "portatil", "surface", "chromebook", "pixelbook"},
            {"desktop", "workstation", "optiplex", "torre", "sobremesa", "imac", "mac-mini", "hp", "dell", "lenovo"},
            {"xiaomi", "redmi", "oneplus", "oppo", "vivo", "iphone", "ipad", "galaxy", "pixel", "phone", "movil", "android"},
            {"lg", "webos", "samsung", "sony", "bravia", "roku", "chromecast", "vizio", "tcl", "hisense", "appletv", "tv"},
            {"hp", "laserjet", "officejet", "deskjet", "canon", "epson", "brother", "lexmark", "kyocera", "printer", "impresora", "print"},
            {"sony", "playstation", "ps4", "ps5", "nintendo", "switch", "xbox", "console", "consola", "steamdeck"},
            {"amazon", "echo", "alexa", "sonos", "bose", "speaker", "altavoz", "homepod", "nest-audio", "google-home"},
            {"espressif", "esp32", "esp8266", "tuya", "shelly", "sonoff", "tasmota", "bulb", "smart-plug", "sensor",
                    "raspberrypi", "raspberry", "particle", "iot"},
            {"synology", "qnap", "nas", "truenas", "wd", "mycloud", "drobo", "asustor"},
            {"hikvision", "dahua", "reolink", "wyze", "axis", "ring", "arlo", "eufy", "camera", "camara", "cam-", "ipcam", "doorbell"},
    };

    public String label() {
        return switch (this) {
            case ROUTER -> "Router";
            case LAPTOP -> "Portátil";
            case DESKTOP -> "Sobremesa";
            case PHONE -> "Móvil";
            case TV -> "Smart TV";
            case PRINTER -> "Impresora";
            case CONSOLE -> "Consola";
            case SPEAKER -> "Altavoz";
            case IOT -> "IoT";
            case NAS -> "NAS";
            case CAMERA -> "Cámara";
            case GENERIC -> "Dispositivo";
        };
    }

    public static DeviceKind classify(String vendor, String hostname, boolean router) {
        if (router) return ROUTER;
        String v = vendor == null ? "" : vendor.toLowerCase(Locale.ROOT);
        String h = hostname == null ? "" : hostname.toLowerCase(Locale.ROOT);

        // PASADA 1: PISTAS FUERTES DEL HOSTNAME, RESUELVEN SOLAPES ANTES DE MIRAR EL FABRICANTE
        for (int i = 0; i < STRONG_HOST.length; i++) {
            for (String word: STRONG_HOST[i]) if (h.contains(word)) return values()[i];
        }
        // PASADA 2: FABRICANTE + HOSTNAME COMPLETO, EN EL ORDEN DE PRIORIDAD DEL ENUM
        String both = v + " " + h;
        for (int i = 0; i < GENERAL.length; i++) {
            for (String word: GENERAL[i]) if (both.contains(word)) return values()[i];
        }
        return GENERIC;
    }
}
