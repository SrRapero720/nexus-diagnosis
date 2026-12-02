package mx.nexus.diagnosis.data;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Tipo de un equipo de red y la heurística única que lo deduce de sus protocolos, nombres y fabricante. */
public enum DeviceKind {
    ROUTER, ACCESS_POINT, COMPUTER, LAPTOP, DESKTOP, PHONE, ANDROID, IPHONE, TABLET, WATCH, TV, STREAMER, SPEAKER, CONSOLE,
    PRINTER, SCANNER, NAS, CAMERA, IOT, GENERIC;

    // PESOS: UN PROTOCOLO QUE IDENTIFICA AL EQUIPO GANA A UN NOMBRE, Y UN NOMBRE GANA A UN FABRICANTE O A UN PUERTO SUELTO
    private static final int STRONG = 100, MEDIUM = 50, WEAK = 15;
    // IDENTIFICADOR DE MODELO APPLE (hw.model) QUE PUBLICAN _device-info Y AIRPLAY: PREFIJO, MAYOR Y MENOR
    private static final Pattern APPLE_MODEL = Pattern.compile("(?i)(iPhone|iPad|AppleTV|AudioAccessory|MacBookPro|MacBookAir"
            + "|MacBook|iMacPro|iMac|Macmini|MacPro|Mac|Watch|AirPort)\\d+,\\d+");

    // BASE DE CADA LETRA DE LATIN EXTENDIDO-A EN FILAS DE 16, MAYUSCULA Y MINUSCULA ALTERNADAS. "." NO SE DESCOMPONE
    private static final String EXTENDED_A = "aaaaaaccccccccdd" + "..eeeeeeeeeegggg" + "gggghh..iiiiiiii" + "i...jjkk.llllll."
            + "...nnnnnn...oooo" + "oo..rrrrrrssssss" + "sstttt..uuuuuuuu" + "uuuuwwyyyzzzzzz.";

    // PALABRAS SEPARADAS POR ESPACIO SON TOKENS SEGUIDOS, "*" AL FINAL ES PREFIJO DEL TOKEN Y "#" UN DIGITO HEXADECIMAL
    private record Hint(DeviceKind kind, Word[][] words) {}
    // PALABRA DE UNA FRASE YA PREPARADA: TEXTO SIN EL "*" FINAL Y SI ES PREFIJO O LLEVA COMODINES HEXADECIMALES
    private record Word(String text, boolean prefix, boolean hex) {}

    // NOMBRES (HOST, MODELO, NOMBRE ANUNCIADO): GANA LA FRASE MAS LARGA Y, A IGUAL LARGO, LA PRIMERA DE ESTA LISTA
    private static final Hint[] NAMES = {
            hint(ROUTER, "router", "gateway", "gw", "ont", "modem", "fritzbox", "fritz box"),
            // PUNTOS DE ACCESO Y MALLAS: EAP (OMADA), UAP/U6/U7 (UNIFI), AIRONET, REPETIDORES Y KITS MESH
            hint(ACCESS_POINT, "access point", "accesspoint", "ap", "omadaeap", "eap*", "uap*", "u6", "u7", "aironet", "repeater",
                    "repetidor", "extender", "deco", "orbi", "velop", "eero", "nest wifi", "google wifi"),
            hint(LAPTOP, "laptop", "notebook", "portatil", "lt", "macbook", "thinkpad", "xps", "zenbook", "vivobook", "ideapad",
                    "latitude", "elitebook", "probook", "galaxy book", "chromebook", "pixelbook", "surface", "framework"),
            hint(DESKTOP, "desktop", "workstation", "optiplex", "torre", "sobremesa", "escritorio", "imac", "mac mini", "macmini",
                    "mac pro", "macpro", "mac studio", "macstudio"),
            hint(COMPUTER, "pc", "computer", "computadora", "windows", "macos", "raspberrypi", "raspberry"),
            // SAMSUNG: SM-R RELOJ, SM-T/SM-X TABLETA Y SM-A/G/S/N/F/M TELEFONO
            hint(WATCH, "watch", "galaxy watch*", "sm r*", "applewatch", "apple watch", "mi band", "miband", "gizmo"),
            hint(STREAMER, "chromecast", "appletv", "apple tv", "firetv", "fire tv", "firestick", "fire stick", "roku", "shield",
                    "streamer", "google tv streamer", "mibox", "mi box"),
            hint(TV, "tv", "smarttv", "smart tv", "androidtv", "android tv", "googletv", "google tv", "webos", "lgwebostv", "bravia",
                    "roku tv", "televisor", "television"),
            hint(TABLET, "tablet", "tableta", "ipad", "galaxy tab", "tab", "sm t*", "sm x*", "kindle", "fire hd"),
            hint(IPHONE, "iphone", "ipod"),
            hint(ANDROID, "android", "galaxy", "pixel", "redmi", "xiaomi", "poco", "oneplus", "huawei p*", "motorola", "moto g*", "oppo",
                    "realme", "sm a*", "sm g*", "sm s*", "sm n*", "sm f*", "sm m*"),
            hint(PHONE, "phone", "smartphone", "movil", "celular", "mobile"),
            // NOMBRES DE FABRICA: NPI (HP JETDIRECT), BRN/BRW (BROTHER), EPSON, XRX (XEROX), RNP (RICOH) Y HPXXXXXX
            hint(PRINTER, "printer", "impresora", "print", "laserjet", "officejet", "deskjet", "pixma", "mfc", "npi######",
                    "brn############", "brw############", "epson######", "xrx############", "rnp############", "hp######"),
            hint(SCANNER, "scanner", "escaner", "scansnap"),
            hint(CONSOLE, "playstation", "ps4", "ps5", "nintendo", "nintendo switch", "xbox", "console", "consola", "steamdeck",
                    "steam deck"),
            hint(SPEAKER, "alexa", "echo dot", "echo show", "echo studio", "echo pop", "amazon echo", "sonos", "speaker", "altavoz",
                    "bocina", "soundbar", "homepod", "nest audio", "nest mini", "home mini", "google home", "nest hub"),
            hint(IOT, "esp32", "esp8266", "esphome", "tuya", "shelly*", "sonoff", "tasmota", "wled", "bulb", "smartplug", "smart plug",
                    "sensor", "particle", "iot", "hue", "wemo", "thermostat", "termostato", "ecobee", "zigbee"),
            hint(NAS, "nas", "truenas", "freenas", "unraid", "openmediavault", "diskstation", "synology", "qnap", "mycloud", "drobo",
                    "asustor", "xserve", "rackmac"),
            hint(CAMERA, "camera", "camara", "cam", "ipcam", "webcam", "doorbell", "timbre", "nest cam", "dvr", "nvr"),
    };

    // FABRICANTES DE CATEGORIA UNICA: SOLO REFUERZAN. NADA MULTI-CATEGORIA (APPLE, SAMSUNG, HP, TP-LINK...) APARECE AQUI
    private static final Hint[] VENDORS = {
            hint(ROUTER, "mikrotik", "ubiquiti", "netgear", "avm", "fritz", "technicolor", "arris", "sagemcom", "calix", "zyxel", "tenda"),
            hint(ACCESS_POINT, "ruckus", "aruba", "cambium"),
            hint(COMPUTER, "raspberry pi"),
            hint(STREAMER, "roku"),
            hint(SPEAKER, "sonos"),
            hint(CONSOLE, "nintendo", "sony interactive"),
            hint(PRINTER, "brother", "lexmark", "kyocera", "epson", "xerox", "ricoh", "konica minolta"),
            hint(NAS, "synology", "qnap", "asustor", "terramaster"),
            hint(CAMERA, "hikvision", "dahua", "reolink", "axis communications", "mobotix", "wyze", "ring llc"),
            hint(IOT, "espressif", "shelly", "sonoff", "itead", "tuya", "particle", "signify", "philips lighting"),
    };

    /** Devuelve la etiqueta en español de México para la tabla y el reporte. */
    public String label() {
        return switch (this) {
            case ROUTER -> "Router";
            case ACCESS_POINT -> "Punto de acceso";
            case COMPUTER -> "Computadora";
            case LAPTOP -> "Laptop";
            case DESKTOP -> "PC de escritorio";
            case PHONE -> "Celular";
            case ANDROID -> "Android";
            case IPHONE -> "iPhone";
            case TABLET -> "Tableta";
            case WATCH -> "Reloj";
            case TV -> "Smart TV";
            case STREAMER -> "Streaming";
            case SPEAKER -> "Bocina";
            case CONSOLE -> "Consola";
            case PRINTER -> "Impresora";
            case SCANNER -> "Escáner";
            case NAS -> "NAS";
            case CAMERA -> "Cámara";
            case IOT -> "IoT";
            case GENERIC -> "Dispositivo";
        };
    }

    /** Verdadero en los tipos de móvil: celular genérico, Android, iPhone o tableta. */
    public boolean mobile() {
        return this == PHONE || this == ANDROID || this == IPHONE || this == TABLET;
    }

    /** Devuelve el tipo de un identificador de modelo Apple (iPhone14,2, iPad13,1, AppleTV6,2, Mac14,2...) o null si no lo es. */
    public static DeviceKind apple(String model) {
        if (model == null) return null;
        Matcher id = APPLE_MODEL.matcher(model.strip());
        if (!id.matches()) return null;
        return switch (id.group(1).toLowerCase(Locale.ROOT)) {
            case "iphone" -> IPHONE;
            case "ipad" -> TABLET;
            case "appletv" -> STREAMER;
            case "audioaccessory" -> SPEAKER;
            case "macbookpro", "macbookair", "macbook" -> LAPTOP;
            case "imacpro", "imac", "macmini", "macpro" -> DESKTOP;
            case "watch" -> WATCH;
            case "airport" -> ACCESS_POINT;
            default -> COMPUTER;
        };
    }

    /** Deduce el tipo sin evidencia de host ni de servicios. */
    public static DeviceKind classify(String vendor, String hostname, boolean router) {
        return classify(vendor, hostname, router, HostEvidence.NONE, ServiceInfo.NONE);
    }

    /**
     * Deduce el tipo sumando reglas en orden de prioridad: el modelo Apple y los protocolos que identifican al equipo
     * pesan 100, los nombres y los protocolos ambiguos 50, y los puertos genéricos y el fabricante 15. Gana la suma
     * mayor y, a igual suma, la regla más prioritaria. La puerta de enlace siempre es ROUTER.
     */
    public static DeviceKind classify(String vendor, String hostname, boolean router, HostEvidence evidence, ServiceInfo services) {
        if (router) return ROUTER;
        HostEvidence e = evidence == null ? HostEvidence.NONE : evidence;
        // LOS SERVICIOS YA ACUMULADOS EN LA EVIDENCIA NO SE VUELVEN A UNIR CONSIGO MISMOS
        ServiceInfo s = services == null || services == e.services() ? e.services() : e.services().merge(services);
        Set<HostEvidence.Signal> signals = EnumSet.noneOf(HostEvidence.Signal.class);
        signals.addAll(e.signals());
        signals.addAll(s.signals());
        String v = vendor == null ? "" : vendor.toLowerCase(Locale.ROOT);
        int[] score = new int[values().length], rank = new int[values().length];
        int[] order = {0};
        // CADA REGLA SUMA UNA VEZ Y rank GUARDA LA PRIMERA (MAS PRIORITARIA) QUE APORTO A CADA TIPO PARA DESEMPATAR
        Scorer add = (kind, weight) -> {
            order[0]++;
            if (kind == null) return;
            if (score[kind.ordinal()] == 0) rank[kind.ordinal()] = order[0];
            score[kind.ordinal()] += weight;
        };
        // 1. IDENTIDAD DE PROTOCOLO: MODELO APPLE, IMPRESION CONFIRMADA, IGD, SONOS, CONTROL DE TV, CAMARA HOMEKIT, ESCANER
        DeviceKind apple = apple(e.model()) != null ? apple(e.model()) : apple(s.model());
        add.score(apple, STRONG);
        boolean print = s.printer() || signals.contains(HostEvidence.Signal.IPP) || signals.contains(HostEvidence.Signal.LPD)
                || signals.contains(HostEvidence.Signal.RAW);
        add.score(s.printer() ? PRINTER : null, STRONG);
        add.score(signals.contains(HostEvidence.Signal.UPNP_GATEWAY) ? ROUTER : null, STRONG);
        add.score(signals.contains(HostEvidence.Signal.SONOS) ? SPEAKER : null, STRONG);
        add.score(signals.contains(HostEvidence.Signal.TV_REMOTE) ? TV : null, STRONG);
        add.score(signals.contains(HostEvidence.Signal.HOMEKIT_CAMERA) ? CAMERA : null, STRONG);
        // UN MULTIFUNCIONAL ANUNCIA IMPRESION Y ESCANEO Y ES IMPRESORA. SOLO EL ESCANEO SIN IMPRESION ES UN ESCANER
        add.score(!print && (signals.contains(HostEvidence.Signal.ESCL) || signals.contains(HostEvidence.Signal.SCANNER)) ? SCANNER : null, STRONG);
        // 2. NOMBRES: HOST, MODELO Y NOMBRE ANUNCIADOS POR EL EQUIPO O SUS SERVICIOS
        add.score(match(NAMES, tokens(hostname + ' ' + e.model() + ' ' + e.announcedName() + ' ' + s.name() + ' ' + s.model()
                + ' ' + s.hostname())), MEDIUM);
        // 3. PLATAFORMA MOVIL: QUICK SHARE DECLARA EL FORMATO (LLAMA LAPTOP A CUALQUIER PC), ADB Y CONTINUITY SOLO LA PLATAFORMA
        add.score(e.quickShare() && e.form() == HostEvidence.Form.TABLET ? TABLET
                : e.quickShare() && e.form() == HostEvidence.Form.LAPTOP && !e.adb() ? COMPUTER
                : e.android() ? ANDROID
                : e.apple() && apple == null ? e.model().isEmpty() ? IPHONE : COMPUTER : null, MEDIUM);
        // 4. PROTOCOLOS QUE APUNTAN A UN TIPO PERO TAMBIEN APARECEN EN OTROS. AIRPLAY DE UN EQUIPO APPLE ES UN APPLE TV
        add.score(signals.contains(HostEvidence.Signal.ANDROID_TV) ? TV : null, MEDIUM);
        add.score(signals.contains(HostEvidence.Signal.ROKU) ? STREAMER : null, MEDIUM);
        add.score(signals.contains(HostEvidence.Signal.AIRPLAY) ? v.contains("apple") ? STREAMER : TV : null, MEDIUM);
        add.score(signals.contains(HostEvidence.Signal.IOS) ? IPHONE : null, MEDIUM);
        add.score(print ? PRINTER : null, MEDIUM);
        add.score(signals.contains(HostEvidence.Signal.RDP) || signals.contains(HostEvidence.Signal.GAMESTREAM) ? COMPUTER : null, MEDIUM);
        add.score(signals.contains(HostEvidence.Signal.MEDIA_RENDERER) ? TV : null, MEDIUM);
        add.score(signals.contains(HostEvidence.Signal.HOMEKIT) ? IOT : null, MEDIUM);
        add.score(signals.contains(HostEvidence.Signal.WPS) ? ACCESS_POINT : null, MEDIUM);
        // 5. INDICIOS DEBILES: SOLO DECIDEN SIN NOMBRE NI PROTOCOLO MEJOR
        add.score(signals.contains(HostEvidence.Signal.CAST) ? STREAMER : null, WEAK);
        add.score(signals.contains(HostEvidence.Signal.AMAZON) ? SPEAKER : null, WEAK);
        add.score(signals.contains(HostEvidence.Signal.DIAL) ? TV : null, WEAK);
        add.score(signals.contains(HostEvidence.Signal.RAOP) || signals.contains(HostEvidence.Signal.SPOTIFY) ? SPEAKER : null, WEAK);
        add.score(signals.contains(HostEvidence.Signal.MEDIA_SERVER) || signals.contains(HostEvidence.Signal.AFP) ? NAS : null, WEAK);
        add.score(signals.contains(HostEvidence.Signal.SMB) || signals.contains(HostEvidence.Signal.NETBIOS)
                || signals.contains(HostEvidence.Signal.WORKSTATION) || signals.contains(HostEvidence.Signal.SSH) ? COMPUTER : null, WEAK);
        add.score(match(VENDORS, tokens(v)), WEAK);
        DeviceKind best = GENERIC;
        for (DeviceKind kind: values())
            if (score[kind.ordinal()] > score[best.ordinal()]
                    || score[kind.ordinal()] > 0 && score[kind.ordinal()] == score[best.ordinal()] && rank[kind.ordinal()] < rank[best.ordinal()])
                best = kind;
        return best;
    }

    @FunctionalInterface
    private interface Scorer { void score(DeviceKind kind, int weight); }

    private static Hint hint(DeviceKind kind, String... phrases) {
        Word[][] split = new Word[phrases.length][];
        for (int i = 0; i < phrases.length; i++) {
            String[] parts = phrases[i].split(" ");
            split[i] = new Word[parts.length];
            for (int j = 0; j < parts.length; j++) {
                boolean prefix = parts[j].endsWith("*");
                split[i][j] = new Word(prefix ? parts[j].substring(0, parts[j].length() - 1) : parts[j], prefix, parts[j].indexOf('#') >= 0);
            }
        }
        return new Hint(kind, split);
    }

    // MINUSCULAS SIN ACENTOS PARTIDAS EN TODO LO QUE NO SEA LETRA O DIGITO: "Contacto-PC" SON contacto Y pc, NUNCA "ont".
    // LOS ACENTOS SE QUITAN CON UNA TABLA: java.text.Normalizer NECESITA nfc.nrm DE ICU, QUE LA IMAGEN NATIVA NO LLEVA
    static List<String> tokens(String text) {
        if (text == null || text.isBlank()) return List.of();
        String lower = text.toLowerCase(Locale.ROOT);
        List<String> out = new ArrayList<>();
        StringBuilder token = new StringBuilder();
        for (int i = 0; i <= lower.length(); i++) {
            char c = i < lower.length() ? fold(lower.charAt(i)) : ' ';
            // UNA MARCA COMBINANTE (TEXTO YA DESCOMPUESTO) ACOMPAÑA A SU LETRA Y NO PARTE EL TOKEN
            if (Character.getType(c) == Character.NON_SPACING_MARK) continue;
            if (c >= 'a' && c <= 'z' || c >= '0' && c <= '9') token.append(c);
            else if (!token.isEmpty()) {
                out.add(token.toString());
                token.setLength(0);
            }
        }
        return out;
    }

    // LETRA LATINA ACENTUADA A SU BASE, IGUAL QUE NFD SIN MARCAS: LATIN-1 POR SWITCH Y LATIN EXTENDIDO-A (U+0100 A U+017F)
    // POR TABLA. LO QUE NFD NO DESCOMPONE (Ł, Œ, Đ...) QUEDA IGUAL Y SEPARA TOKENS
    static char fold(char c) {
        if (c >= 0x100 && c < 0x180) {
            char base = EXTENDED_A.charAt(c - 0x100);
            return base == '.' ? c : base;
        }
        return switch (c) {
            case 'á', 'à', 'â', 'ã', 'ä', 'å' -> 'a';
            case 'é', 'è', 'ê', 'ë' -> 'e';
            case 'í', 'ì', 'î', 'ï' -> 'i';
            case 'ó', 'ò', 'ô', 'õ', 'ö' -> 'o';
            case 'ú', 'ù', 'û', 'ü' -> 'u';
            case 'ñ' -> 'n';
            case 'ç' -> 'c';
            case 'ý', 'ÿ' -> 'y';
            default -> c;
        };
    }

    // LA FRASE CON MAS TOKENS ES LA MAS ESPECIFICA ("android tv" GANA A "android") Y A IGUAL LARGO GANA LA PRIMERA DE LA LISTA
    private static DeviceKind match(Hint[] hints, List<String> tokens) {
        DeviceKind best = null;
        int size = 0;
        for (Hint hint: hints)
            for (Word[] words: hint.words()) {
                if (words.length <= size) continue;
                for (int start = 0; start + words.length <= tokens.size(); start++) {
                    boolean all = true;
                    for (int i = 0; i < words.length && all; i++) all = same(tokens.get(start + i), words[i]);
                    if (!all) continue;
                    best = hint.kind();
                    size = words.length;
                    break;
                }
            }
        return best;
    }

    private static boolean same(String token, Word word) {
        if (word.prefix()) return token.startsWith(word.text());
        if (!word.hex()) return token.equals(word.text());
        if (token.length() != word.text().length()) return false;
        for (int i = 0; i < word.text().length(); i++) {
            char expected = word.text().charAt(i), actual = token.charAt(i);
            if (expected == '#' ? Character.digit(actual, 16) < 0 : expected != actual) return false;
        }
        return true;
    }
}
