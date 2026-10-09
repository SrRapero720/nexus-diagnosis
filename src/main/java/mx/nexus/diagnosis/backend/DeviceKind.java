package mx.nexus.diagnosis.backend;

import java.util.Locale;
import mx.nexus.diagnosis.backend.result.ServiceInfo;

// CLASIFICA UN DISPOSITIVO DE RED POR SU HOSTNAME Y SU FABRICANTE (OUI) PARA QUE LA UI ELIJA EL ICONO.
public enum DeviceKind {
    ROUTER, LAPTOP, DESKTOP, PHONE, ANDROID, WATCH, TV, PRINTER, CONSOLE, SPEAKER, IOT, NAS, CAMERA, GENERIC;

    // REGLA: UNA CATEGORIA Y LAS PALABRAS QUE LA DISPARAN (SUBCADENAS EN MINUSCULAS)
    private record Rule(DeviceKind kind, String... words) {}

    // PISTAS DE HOSTNAME: TIPO DE DISPOSITIVO O MODELO. UNICA VIA QUE ASCIENDE DE CATEGORIA; SE MIRA PRIMERO
    private static final Rule[] HOST_HINTS = {
            new Rule(ROUTER, "router", "gateway", "-gw", "gw-", "ont", "access-point", "accesspoint", "modem"),
            new Rule(LAPTOP, "laptop", "notebook", "portatil", "-lt", "macbook", "thinkpad", "xps", "zenbook",
                    "framework", "surface", "chromebook", "pixelbook"),
            new Rule(DESKTOP, "desktop", "workstation", "pc-", "-pc", "optiplex", "torre", "sobremesa", "imac",
                    "mac-mini", "macmini"),
            // MODELOS SAMSUNG: SM-R RELOJ; SM-A/G/S/N/F/M/T TELEFONO O TABLET
            new Rule(WATCH, "watch", "galaxy-watch", "sm-r", "applewatch", "apple-watch", "mi-band", "gizmo"),
            new Rule(TV, "webos", "androidtv", "android-tv", "android tv", "googletv", "google-tv", "google tv",
                    "firetv", "fire-tv", "smart-tv", "smarttv", "bravia", "appletv", "apple-tv", "-tv", "tv-",
                    "shield-tv"),
            new Rule(PHONE, "iphone", "ipad", "phone", "movil", "android-", "galaxy", "pixel", "redmi", "oneplus",
                    "huawei-p", "sm-a", "sm-g", "sm-s", "sm-n", "sm-f", "sm-m", "sm-t"),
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
                    "calix", "ruckus", "aruba", "zyxel", "tenda"),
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
            case LAPTOP -> "Portátil";
            case DESKTOP -> "Sobremesa";
            case PHONE -> "Móvil";
            case ANDROID -> "Android probable";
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

    public static DeviceKind classify(String vendor, String hostname, boolean router) {
        return classify(vendor, hostname, router, false);
    }

    public static DeviceKind classify(String vendor, String hostname, boolean router, boolean android) {
        return classify(vendor, hostname, router, android, ServiceInfo.NONE);
    }

    public static DeviceKind classify(String vendor, String hostname, boolean router, boolean android, ServiceInfo services) {
        if (router) return ROUTER;
        if (services != null && services.printer()) return PRINTER;
        String h = hostname == null ? "" : hostname.toLowerCase(Locale.ROOT);
        // PASADA 1: HOSTNAME (TIPO O MODELO), LO MAS ESPECIFICO
        if (!h.isEmpty()) {
            for (Rule r: HOST_HINTS) {
                for (String w: r.words()) if (h.contains(w)) return r.kind();
            }
        }
        // ADB IDENTIFICA LA PLATAFORMA CON MAS FUERZA QUE UNA CATEGORIA DEDUCIDA SOLO DEL OUI.
        if (android) return ANDROID;
        // PASADA 2: FABRICANTE DE CATEGORIA UNICA; UN VENDOR MULTI-CATEGORIA SIN HOSTNAME QUEDA GENERIC
        String v = vendor == null ? "" : vendor.toLowerCase(Locale.ROOT);
        if (!v.isEmpty()) {
            for (Rule r: VENDOR_SINGLE) {
                for (String w: r.words()) if (v.contains(w)) return r.kind();
            }
        }
        return GENERIC;
    }
}
