package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.backend.result.TopologyUpstream;
import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.DualStack;
import mx.nexus.diagnosis.backend.Eyeballs;
import mx.nexus.diagnosis.backend.Pmtu;

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.List;

// MAPEO PURO DE BUFFERBLOAT, DOBLE PILA, PMTU, NIC, WI-FI, RUTAS Y TÚNELES A ESTADOS Y TEXTO EN ESPAÑOL.
// COMPARTE LOS VEREDICTOS DE LA INTERFAZ Y EL REPORTE SIN DEPENDER DE JAVAFX.
public final class PathVerdict {
    private PathVerdict() {}

    // UN DRIVER SE MARCA DESACTUALIZADO SI SU FECHA SUPERA ESTE NUMERO DE AÑOS
    public static final int MAX_DRIVER_AGE = 3;

    private static final Pattern YEAR = Pattern.compile("\\d{4}");

    // ===================== BUFFERBLOAT =====================

    // NOTA WAVEFORM A ESTADO: A+/A/B PASAN (VERDE), C JUSTITO (AMBAR), D/F MAL (ROJO); N/A O SIN NOTA = NEUTRAL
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

    public static State pmtuState(Pmtu.PathMtu path, int linkMtu) {
        if (path == null || Pmtu.UNKNOWN.equals(path.verdict()) || path.mtu() <= 0) return State.NEUTRAL;
        if (Pmtu.BLACK_HOLE.equals(path.verdict())) return State.BAD;
        if (path.mtu() < 1280 || linkMtu > 0 && path.mtu() > linkMtu) return State.AMBER;
        return State.GOOD;
    }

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

    // 1492 ES COMPATIBLE CON PPPOE, PERO LA DIFERENCIA DE MTU ENTRE FAMILIAS NO PRUEBA EL ENCAPSULADO.
    public static String pppoeHint(int mtuV4, int mtuV6, Pmtu.PathMtu pm) {
        if (pm == null || !Pmtu.REDUCED.equals(pm.verdict())) return null;
        if (pm.mtu() != 1492) return null;
        return "PMTU 1492 compatible con PPPoE; no confirma el protocolo ni indica una avería";
    }

    // ===================== DOBLE PILA / HAPPY EYEBALLS =====================

    public static State dualStackState(DualStack.Verdict v) {
        if (v == null) return State.NEUTRAL;
        return switch (v) {
            case DUAL_OK -> State.GOOD;
            case V6_BROKEN -> State.BAD;
            case V4_ONLY -> State.NEUTRAL;
            case V6_ONLY, V4_BROKEN -> State.AMBER;
        };
    }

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

    // VEREDICTO FINO DE Eyeballs: ES LA SEÑAL ACCIONABLE AUNQUE LA PILL GRUESA DE DOBLE PILA SE VEA SANA
    public static State eyeState(Eyeballs.Verdict v) {
        if (v == null) return State.NEUTRAL;
        return switch (v) {
            case V6_OK -> State.GOOD;
            case V6_SLOW -> State.AMBER;
            case V6_CONNECT_FAIL, V6_TLS_STALL, V4_FAIL -> State.BAD;
            case NO_V6 -> State.NEUTRAL;
        };
    }

    public static String eyeText(Eyeballs.Verdict v) {
        if (v == null) return "Sin medir";
        return switch (v) {
            case V6_OK -> "IPv6 sana";
            case V6_SLOW -> "IPv6 lenta";
            case V6_CONNECT_FAIL -> "IPv6 roto — algunas páginas cuelgan";
            case V6_TLS_STALL -> "IPv6: TLS se atasca (agujero negro de MTU)";
            case V4_FAIL -> "IPv4 sin salida";
            case NO_V6 -> "Sin IPv6 global";
        };
    }

    // ESTADO DE UNA PIERNA HACIA UN ANCLA: NO RESUELVE/NO CONECTA/TLS OK/TLS ATASCADO/TLS FALLA
    public static String legText(Eyeballs.Leg l) {
        if (l == null || !l.resolved()) return "—";
        if (!l.connected()) return "sin conexión";
        if (l.tls()) return l.connectMs() + " ms · TLS correcto";
        if (l.tlsStall()) return l.connectMs() + " ms · TLS atasco";
        return l.connectMs() + " ms · TLS falla";
    }

    public static State legState(Eyeballs.Leg l) {
        if (l == null || !l.resolved()) return State.NEUTRAL;
        if (!l.connected()) return State.BAD;
        if (l.tls()) return State.GOOD;
        if (l.tlsStall()) return State.BAD;
        return State.AMBER;
    }

    // ===================== NIC =====================

    // AÑO DEL DRIVER A PARTIR DE UNA FECHA REG_SZ (M-D-AAAA O AAAA-M-D): PRIMER GRUPO DE 4 DIGITOS EN RANGO, O -1
    public static int driverYear(String date) {
        if (date == null || date.isBlank()) return -1;
        Matcher m = YEAR.matcher(date);
        while (m.find()) {
            int y = Integer.parseInt(m.group());
            if (y >= 1990 && y <= 2100) return y;
        }
        return -1;
    }

    public static boolean driverOutdated(String date, int currentYear, int maxAgeYears) {
        int y = driverYear(date);
        return y > 0 && currentYear - y > maxAgeYears;
    }

    public static State driverState(String date, int currentYear) {
        int y = driverYear(date);
        if (y <= 0) return State.NEUTRAL;
        return currentYear - y > MAX_DRIVER_AGE ? State.AMBER : State.GOOD;
    }

    // SALUD POR CONTADORES: TASA ACTUAL >0 = ROJO (ERRORES EN CURSO); SOLO ACUMULADO >0 = AMBAR; TODO 0 = VERDE
    public static State counterState(long inErrRate, long outErrRate, long inDiscRate, long outDiscRate,
                                     long inErr, long outErr, long inDisc, long outDisc) {
        if (inErrRate > 0 || outErrRate > 0 || inDiscRate > 0 || outDiscRate > 0) return State.BAD;
        if (inErr > 0 || outErr > 0 || inDisc > 0 || outDisc > 0) return State.AMBER;
        return State.GOOD;
    }

    // ESTADO DEL MEDIO (mediaConnectState): 1 CONECTADO, 2 DESCONECTADO, OTRO DESCONOCIDO
    public static State mediaState(int mediaConnectState) {
        if (mediaConnectState == 1) return State.GOOD;
        if (mediaConnectState == 2) return State.BAD;
        return State.NEUTRAL;
    }

    // SOLO NICS FISICOS: EL BUS ES PCI O USB (SetupAPI TAMBIEN DEVUELVE MINIPUERTOS WAN Y VIRTUALES ROOT)
    public static boolean physicalBus(String busType) {
        if (busType == null) return false;
        String b = busType.toUpperCase();
        return b.equals("PCI") || b.equals("USB");
    }

    // ===================== WIFI =====================

    // CONTENCION DEL CANAL POR EMISORES ESTIMADOS COMPETIDORES: 0 LIMPIO, 1-2 AMBAR, >=3 ROJO
    public static State congestionState(int contention) {
        if (contention <= 0) return State.GOOD;
        return contention >= 3 ? State.BAD : State.AMBER;
    }

    // ===================== CGNAT =====================

    public static String cgnatCriterionText(TopologyUpstream.CgnatCriterion c) {
        return switch (c) {
            case SHARED_RANGE -> "rango compartido 100.64/10 (a)";
            case PRIVATE_LAYERS -> "≥2 capas de NAT privadas (b)";
            case SAME_ASN -> "AS del primer salto público == AS público (c)";
        };
    }

    // ===================== TUNEL / VPN EN LA RUTA POR DEFECTO =====================

    // ADAPTADOR DE LA RUTA POR DEFECTO ACTIVA v4: MENOR METRICA ENTRE LAS RUTAS /0 v4; SU ifIndex MAPEA AL NIC
    public static AdapterFacts.Nic defaultPathNic(AdapterFacts.Snapshot snap) {
        if (snap == null) return null;
        int index = AdapterFacts.effectiveDefaultIfIndex(snap, List.of(), false);
        for (AdapterFacts.Nic n: snap.nics()) if (n.ifIndex() == index) return n;
        return snap.primary();
    }

    // ¿HAY TUNEL/VIRTUAL EN LA RUTA POR DEFECTO? CATEGORIA TUNNEL/OTHER (PPP, WinTun) O BUS ROOT (VSWITCH, TAP)
    public static boolean tunnelInDefaultPath(AdapterFacts.Category cat, String busType) {
        boolean virtualCat = cat == AdapterFacts.Category.TUNNEL || cat == AdapterFacts.Category.OTHER;
        boolean rootBus = busType != null && busType.equalsIgnoreCase("ROOT");
        return virtualCat || rootBus;
    }
}
