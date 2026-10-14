package mx.nexus.diagnosis.data;

import java.util.Locale;

// CLASIFICA UN DISPOSITIVO DE RED POR SU HOSTNAME, SU EVIDENCIA DE MOVIL Y SU FABRICANTE (OUI) PARA QUE LA UI ELIJA EL ICONO.
public enum DeviceKind {
    ROUTER, ACCESS_POINT, LAPTOP, DESKTOP, PHONE, ANDROID, IPHONE, WATCH, TV, PRINTER, CONSOLE, SPEAKER, IOT, NAS, CAMERA, GENERIC;

    // REGLA: UNA CATEGORIA Y LAS PALABRAS QUE LA DISPARAN (SUBCADENAS EN MINUSCULAS)
    private record Rule(DeviceKind kind, String... words) {}

    // PISTAS DE HOSTNAME O MODELO: UNICA VIA QUE ASCIENDE DE CATEGORIA; SE MIRA PRIMERO Y EN ESTE ORDEN
    private static final Rule[] HOST_HINTS = {
            new Rule(ROUTER, "router", "gateway", "-gw", "gw-", "ont", "modem"),
            // PUNTOS DE ACCESO Y MALLAS WI-FI: EAP (TP-LINK OMADA), UAP/U6/U7 (UNIFI), AIRONET, REPETIDORES Y KITS MESH
            new Rule(ACCESS_POINT, "access-point", "accesspoint", "omadaeap", "eap", "uap", "u6-", "u7-", "aironet", "repeater",
                    "extender", "deco", "orbi", "velop", "eero", "nest-wifi", "google-wifi"),
            new Rule(LAPTOP, "laptop", "notebook", "portatil", "-lt", "macbook", "thinkpad", "xps", "zenbook",
                    "framework", "surface", "chromebook", "pixelbook"),
            new Rule(DESKTOP, "desktop", "workstation", "pc-", "-pc", "optiplex", "torre", "sobremesa", "imac",
                    "mac-mini", "macmini", "mac-pro", "macpro", "mac-studio", "macstudio"),
            // MODELOS SAMSUNG: SM-R RELOJ; SM-A/G/S/N/F/M/T TELEFONO O TABLET
            new Rule(WATCH, "watch", "galaxy-watch", "sm-r", "applewatch", "apple-watch", "mi-band", "gizmo"),
            new Rule(TV, "webos", "androidtv", "android-tv", "android tv", "googletv", "google-tv", "google tv",
                    "firetv", "fire-tv", "smart-tv", "smarttv", "bravia", "appletv", "apple-tv", "-tv", "tv-",
                    "shield-tv"),
            new Rule(IPHONE, "iphone", "ipad", "ipod"),
            new Rule(ANDROID, "android", "galaxy", "pixel", "redmi", "xiaomi", "poco", "oneplus", "huawei-p", "motorola",
                    "moto-g", "moto g", "oppo", "realme", "sm-a", "sm-g", "sm-s", "sm-n", "sm-f", "sm-m", "sm-t"),
            new Rule(PHONE, "phone", "movil", "móvil", "celular", "mobile"),
            new Rule(PRINTER, "printer", "impresora", "print", "laserjet", "officejet", "deskjet"),
            new Rule(CONSOLE, "playstation", "ps4", "ps5", "nintendo", "switch", "xbox", "console", "consola",
                    "steamdeck", "steam-deck"),
            new Rule(SPEAKER, "echo", "alexa", "sonos", "speaker", "altavoz", "homepod", "nest-audio", "google-home"),
            new Rule(IOT, "esp32", "esp8266", "tuya", "shelly", "sonoff", "tasmota", "bulb", "smart-plug", "sensor",
                    "raspberrypi", "raspberry", "particle", "iot"),
            new Rule(NAS, "nas", "truenas", "diskstation", "mycloud", "drobo", "asustor"),
            new Rule(CAMERA, "camera", "camara", "cam-", "ipcam", "doorbell", "nest-cam"),
    };

    // FABRICANTES DE CATEGORIA UNICA: SEGUROS DE CLASIFICAR SIN HOSTNAME. NADA MULTI-CATEGORIA APARECE AQUI
    private static final Rule[] VENDOR_SINGLE = {
            new Rule(ROUTER, "mikrotik", "ubiquiti", "netgear", "avm", "fritz", "technicolor", "arris", "sagemcom",
                    "calix", "zyxel", "tenda"),
            new Rule(ACCESS_POINT, "ruckus", "aruba", "cambium"),
            new Rule(PRINTER, "brother", "lexmark", "kyocera", "epson"),
            new Rule(CAMERA, "hikvision", "dahua", "reolink", "axis communications", "mobotix"),
            new Rule(NAS, "synology", "qnap", "asustor", "terramaster"),
            new Rule(SPEAKER, "sonos"),
            new Rule(IOT, "espressif", "shelly", "sonoff", "tuya", "particle"),
            new Rule(CONSOLE, "nintendo"),
    };

    public String label() {
        return switch (this) {
            case ROUTER -> "Router";
            case ACCESS_POINT -> "Punto de acceso";
            case LAPTOP -> "Portátil";
            case DESKTOP -> "Sobremesa";
            case PHONE -> "Móvil";
            case ANDROID -> "Android";
            case IPHONE -> "iPhone / iPad";
            case WATCH -> "Reloj";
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

    /** Verdadero en los tipos de móvil: teléfono genérico, Android o iPhone / iPad. */
    public boolean mobile() {
        return this == PHONE || this == ANDROID || this == IPHONE;
    }

    public static DeviceKind classify(String vendor, String hostname, boolean router) {
        return classify(vendor, hostname, router, HostEvidence.NONE, ServiceInfo.NONE);
    }

    public static DeviceKind classify(String vendor, String hostname, boolean router, HostEvidence evidence, ServiceInfo services) {
        if (router) return ROUTER;
        if (services != null && services.printer()) return PRINTER;
        String h = hostname == null ? "" : hostname.toLowerCase(Locale.ROOT);
        // PASADA 1: HOSTNAME O MODELO (TIPO O FORMATO), LO MAS ESPECIFICO
        if (!h.isEmpty()) {
            for (Rule r: HOST_HINTS) {
                for (String w: r.words()) if (h.contains(w)) return r.kind();
            }
        }
        // PASADA 2: EL ANUNCIO DEL PROPIO MOVIL. QUICK SHARE DECLARA EL FORMATO; ADB Y CONTINUITY SOLO LA PLATAFORMA, Y UN
        // MAC SIN PISTA DE MODELO CAE EN PORTATIL, NUNCA EN IPHONE
        if (evidence != null) {
            if (evidence.form() == HostEvidence.Form.LAPTOP) return LAPTOP;
            if (evidence.android()) return ANDROID;
            if (evidence.apple()) return evidence.model().isEmpty() ? IPHONE : LAPTOP;
        }
        // PASADA 3: FABRICANTE DE CATEGORIA UNICA; UN VENDOR MULTI-CATEGORIA SIN HOSTNAME QUEDA GENERIC
        String v = vendor == null ? "" : vendor.toLowerCase(Locale.ROOT);
        if (!v.isEmpty()) {
            for (Rule r: VENDOR_SINGLE) {
                for (String w: r.words()) if (v.contains(w)) return r.kind();
            }
        }
        return GENERIC;
    }
}
