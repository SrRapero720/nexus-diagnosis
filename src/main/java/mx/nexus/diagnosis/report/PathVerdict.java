package mx.nexus.diagnosis.report;


import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.component.DualStack;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.component.Pmtu;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.Adapter;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Mapeo puro de bufferbloat, doble pila, PMTU, NIC, Wi-Fi, rutas y túneles a estados y texto, sin depender de JavaFX. */
public final class PathVerdict {
    private PathVerdict() {}

    // UN DRIVER SE MARCA DESACTUALIZADO SI SU FECHA SUPERA ESTE NUMERO DE AÑOS
    public static final int MAX_DRIVER_AGE = 3;

    private static final Pattern YEAR = Pattern.compile("\\d{4}");

    // ===================== BUFFERBLOAT =====================

    /** Devuelve el estado de la nota Waveform, donde A+, A y B pasan, C es ámbar, D y F son rojo y sin nota es neutral. */
    public static State gradeState(String grade) {
        if (grade == null) return State.NEUTRAL;
        return switch (grade) {
            case "A+", "A", "B" -> State.GOOD;
            case "C" -> State.AMBER;
            case "D", "F" -> State.BAD;
            default -> State.NEUTRAL;
        };
    }

    // ===================== PMTU =====================

    /** Devuelve el estado de la MTU de ruta frente a la MTU del enlace. */
    public static State pmtuState(Pmtu.PathMtu path, int linkMtu) {
        if (path == null || Pmtu.UNKNOWN.equals(path.verdict()) || path.mtu() <= 0) return State.NEUTRAL;
        if (Pmtu.BLACK_HOLE.equals(path.verdict())) return State.BAD;
        if (path.mtu() < 1280 || linkMtu > 0 && path.mtu() > linkMtu) return State.AMBER;
        return State.GOOD;
    }

    /** Devuelve el texto de la MTU de ruta frente a la MTU del enlace. */
    public static String pmtuText(Pmtu.PathMtu path, int linkMtu) {
        if (path == null || Pmtu.UNKNOWN.equals(path.verdict()) || path.mtu() <= 0) return "Sin medir";
        String value = "PMTU " + path.mtu();
        if (Pmtu.BLACK_HOLE.equals(path.verdict())) return value + " · posible agujero negro";
        if (linkMtu > 0 && path.mtu() > linkMtu) return value + " · medición incoherente con MTU local " + linkMtu;
        if (path.mtu() < 1280) return value + " · inusualmente bajo";
        if (path.mtu() == 1492) return value + " · compatible con PPPoE";
        if (path.mtu() == linkMtu) return value + " · límite del adaptador";
        return value + (linkMtu > path.mtu() ? " · límite de la ruta" : " · sin pérdida por tamaño");
    }

    /** Devuelve la pista de PPPoE si la MTU de ruta es 1492 y está reducida, o null si no aplica. */
    public static String pppoeHint(int mtuV4, int mtuV6, Pmtu.PathMtu pm) {
        if (pm == null || !Pmtu.REDUCED.equals(pm.verdict())) return null;
        if (pm.mtu() != 1492) return null;
        return "PMTU 1492 compatible con PPPoE; no confirma el protocolo ni indica una avería";
    }

    // ===================== DOBLE PILA / HAPPY EYEBALLS =====================

    /** Devuelve el estado del veredicto grueso de doble pila. */
    public static State dualStackState(DualStack.Verdict v) {
        if (v == null) return State.NEUTRAL;
        return switch (v) {
            case DUAL_OK -> State.GOOD;
            case V6_BROKEN -> State.BAD;
            case V4_ONLY -> State.NEUTRAL;
            case V6_ONLY, V4_BROKEN -> State.AMBER;
        };
    }

    /** Devuelve el texto del veredicto grueso de doble pila. */
    public static String dualStackText(DualStack.Verdict v) {
        if (v == null) return "Sin medir";
        return switch (v) {
            case DUAL_OK -> "Doble pila correcta";
            case V6_BROKEN -> "IPv6 rota (algunas páginas cuelgan)";
            case V4_ONLY -> "Solo IPv4";
            case V6_ONLY -> "Solo IPv6";
            case V4_BROKEN -> "IPv4 rota";
        };
    }

    /** Devuelve el estado del veredicto fino de Happy Eyeballs. */
    public static State eyeState(Eyeballs.Verdict v) {
        if (v == null) return State.NEUTRAL;
        return switch (v) {
            case V6_OK -> State.GOOD;
            case V6_SLOW -> State.AMBER;
            case V6_CONNECT_FAIL, V6_TLS_STALL, V4_FAIL -> State.BAD;
            case NO_V6 -> State.NEUTRAL;
        };
    }

    /** Devuelve el texto del veredicto fino de Happy Eyeballs. */
    public static String eyeText(Eyeballs.Verdict v) {
        if (v == null) return "Sin medir";
        return switch (v) {
            case V6_OK -> "IPv6 sana";
            case V6_SLOW -> "IPv6 lenta";
            case V6_CONNECT_FAIL -> "IPv6 sin conexión: algunas páginas cuelgan";
            case V6_TLS_STALL -> "IPv6: TLS se atasca (agujero negro de MTU)";
            case V4_FAIL -> "IPv4 sin salida";
            case NO_V6 -> "Sin IPv6 global";
        };
    }

    /** Devuelve el texto de una pierna hacia un ancla. */
    public static String legText(Eyeballs.Leg l) {
        if (l == null || !l.resolved()) return "-";
        if (!l.connected()) return "sin conexión";
        if (l.tls()) return l.connectMs() + " ms · TLS correcto";
        if (l.tlsStall()) return l.connectMs() + " ms · TLS atasco";
        return l.connectMs() + " ms · TLS falla";
    }

    /** Devuelve el estado de una pierna hacia un ancla. */
    public static State legState(Eyeballs.Leg l) {
        if (l == null || !l.resolved()) return State.NEUTRAL;
        if (!l.connected()) return State.BAD;
        if (l.tls()) return State.GOOD;
        if (l.tlsStall()) return State.BAD;
        return State.AMBER;
    }

    // ===================== NIC =====================

    /** Devuelve el año de un driver a partir de su fecha, o -1 si no se reconoce. */
    public static int driverYear(String date) {
        if (date == null || date.isBlank()) return -1;
        Matcher m = YEAR.matcher(date);
        while (m.find()) {
            int y = Integer.parseInt(m.group());
            if (y >= 1990 && y <= 2100) return y;
        }
        return -1;
    }

    /** Indica si el driver supera la antigüedad máxima. */
    public static boolean driverOutdated(String date, int currentYear, int maxAgeYears) {
        int y = driverYear(date);
        return y > 0 && currentYear - y > maxAgeYears;
    }

    /** Devuelve el estado de la antigüedad del driver, neutral si no hay fecha. */
    public static State driverState(String date, int currentYear) {
        int y = driverYear(date);
        if (y <= 0) return State.NEUTRAL;
        return currentYear - y > MAX_DRIVER_AGE ? State.AMBER : State.GOOD;
    }

    /** Devuelve el estado de los contadores de errores, rojo si hay tasa actual, ámbar si solo hay acumulado y verde si todo es cero. */
    public static State counterState(long inErrRate, long outErrRate, long inDiscRate, long outDiscRate,
                                     long inErr, long outErr, long inDisc, long outDisc) {
        if (inErrRate > 0 || outErrRate > 0 || inDiscRate > 0 || outDiscRate > 0) return State.BAD;
        if (inErr > 0 || outErr > 0 || inDisc > 0 || outDisc > 0) return State.AMBER;
        return State.GOOD;
    }

    /** Devuelve el estado del medio, donde 1 es conectado, 2 desconectado y otro valor desconocido. */
    public static State mediaState(int mediaConnectState) {
        if (mediaConnectState == 1) return State.GOOD;
        if (mediaConnectState == 2) return State.BAD;
        return State.NEUTRAL;
    }

    /** Indica si el bus corresponde a un NIC físico (PCI o USB). */
    public static boolean physicalBus(String busType) {
        if (busType == null) return false;
        String b = busType.toUpperCase();
        return b.equals("PCI") || b.equals("USB");
    }

    // ===================== WIFI =====================

    /** Devuelve el estado de la contención del canal, limpio con 0, ámbar con 1 o 2 y rojo desde 3. */
    public static State congestionState(int contention) {
        if (contention <= 0) return State.GOOD;
        return contention >= 3 ? State.BAD : State.AMBER;
    }

    // ===================== CGNAT =====================

    /** Devuelve el texto de un criterio CGNAT. */
    public static String cgnatCriterionText(TopologyUpstream.CgnatCriterion c) {
        return switch (c) {
            case SHARED_RANGE -> "rango compartido 100.64/10 (a)";
            case PRIVATE_LAYERS -> "≥2 capas de NAT privadas (b)";
            case SAME_ASN -> "AS del primer salto público == AS público (c)";
        };
    }

    // ===================== TUNEL / VPN EN LA RUTA POR DEFECTO =====================

    /** Indica si hay un túnel o adaptador virtual en la ruta por defecto. */
    public static boolean tunnelInDefaultPath(Adapter.Category cat, String busType) {
        boolean virtualCat = cat == Adapter.Category.TUNNEL || cat == Adapter.Category.OTHER;
        boolean rootBus = busType != null && busType.equalsIgnoreCase("ROOT");
        return virtualCat || rootBus;
    }
}
