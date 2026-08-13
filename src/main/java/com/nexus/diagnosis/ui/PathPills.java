package com.nexus.diagnosis.ui;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.Bufferbloat;
import com.nexus.diagnosis.net.DualStack;
import com.nexus.diagnosis.net.Eyeballs;
import com.nexus.diagnosis.net.Iphlp;
import com.nexus.diagnosis.net.Pmtu;
import com.nexus.diagnosis.net.Topology;
import com.nexus.diagnosis.ui.DnsPills.State;

/**
 * Mapeo puro (sin JavaFX) de los veredictos de ruta y enlace a estados de pildora y a texto en español. Reune
 * la logica de las tarjetas de la seccion "Ruta y enlace" (bufferbloat, doble pila, PMTU, NIC, WiFi, ruta y
 * tunel) fuera de la GUI para poder probarla sin arrancar el toolkit; DashboardView solo pinta lo que devuelve.
 */
public final class PathPills {
    private PathPills() {}

    // UN DRIVER SE MARCA DESACTUALIZADO SI SU FECHA SUPERA ESTE NUMERO DE AÑOS
    static final int MAX_DRIVER_AGE = 3;

    private static final DateTimeFormatter HM = DateTimeFormatter.ofPattern("HH:mm");
    private static final Pattern YEAR = Pattern.compile("\\d{4}");

    // ===================== BUFFERBLOAT (§7 EXT.) =====================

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

    // ===================== PMTU (§X1) =====================

    public static State pmtuState(String verdict) {
        if (verdict == null) return State.NEUTRAL;
        return switch (verdict) {
            case Pmtu.CLEAN -> State.GOOD;
            case Pmtu.REDUCED -> State.AMBER;
            case Pmtu.BLACK_HOLE -> State.BAD;
            default -> State.NEUTRAL;
        };
    }

    public static String pmtuText(String verdict) {
        if (verdict == null) return "Sin medir";
        return switch (verdict) {
            case Pmtu.CLEAN -> "Ruta limpia a 1500";
            case Pmtu.REDUCED -> "MTU reducida por el operador";
            case Pmtu.BLACK_HOLE -> "Agujero negro de MTU";
            default -> "Sin medir";
        };
    }

    // FIRMA PPPoE: MTU v6 POR DEBAJO DE v4 Y UN PMTU REDUCIDO <=1492 ES EL PATRON CLASICO DEL ENLACE PPPoE
    public static String pppoeHint(int mtuV4, int mtuV6, Pmtu.PathMtu pm) {
        if (pm == null || !Pmtu.REDUCED.equals(pm.verdict())) return null;
        if (mtuV6 <= 0 || mtuV6 >= mtuV4 || mtuV6 > 1492 || pm.mtu() > 1492) return null;
        return "Firma de enlace PPPoE: MTU v6 " + mtuV6 + " bajo v4 " + mtuV4 + " y PMTU " + pm.mtu() + " reducida";
    }

    // ===================== DOBLE PILA / HAPPY EYEBALLS (§8) =====================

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
        if (l.tls()) return l.connectMs() + " ms · TLS ok";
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

    // ===================== NIC (§9) =====================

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

    static boolean driverOutdated(String date, int currentYear, int maxAgeYears) {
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
    static boolean physicalBus(String busType) {
        if (busType == null) return false;
        String b = busType.toUpperCase();
        return b.equals("PCI") || b.equals("USB");
    }

    // ===================== WIFI (§12) =====================

    // CONGESTION 2.4GHz POR APs FUERA DE 1/6/11: 0 LIMPIO (VERDE), 1-2 AMBAR, >=3 ROJO
    public static State congestionState(int overlap24) {
        if (overlap24 <= 0) return State.GOOD;
        return overlap24 >= 3 ? State.BAD : State.AMBER;
    }

    // ===================== CGNAT (§X4) =====================

    public static String cgnatCriterionText(Topology.CgnatCriterion c) {
        return switch (c) {
            case SHARED_RANGE -> "rango compartido 100.64/10 (a)";
            case PRIVATE_LAYERS -> "≥2 capas de NAT privadas (b)";
            case SAME_ASN -> "AS del primer salto público == AS público (c)";
        };
    }

    // ===================== TUNEL / VPN EN LA RUTA POR DEFECTO (§X1/§X7) =====================

    // ADAPTADOR DE LA RUTA POR DEFECTO ACTIVA v4: MENOR METRICA ENTRE LAS RUTAS /0 v4; SU ifIndex MAPEA AL NIC
    static AdapterFacts.Nic defaultPathNic(AdapterFacts.Snapshot snap) {
        if (snap == null) return null;
        Iphlp.Route best = null;
        for (Iphlp.Route r: snap.routes()) {
            if (r.isDefault() && r.destPrefix().indexOf(':') < 0 && !r.loopback()) {
                if (best == null || r.metric() < best.metric()) best = r;
            }
        }
        if (best == null) return snap.primary();
        for (AdapterFacts.Nic n: snap.nics()) if (n.ifIndex() == best.ifIndex()) return n;
        return snap.primary();
    }

    // ¿HAY TUNEL/VIRTUAL EN LA RUTA POR DEFECTO? CATEGORIA TUNNEL/OTHER (PPP, WinTun) O BUS ROOT (VSWITCH, TAP)
    static boolean tunnelInDefaultPath(AdapterFacts.Category cat, String busType) {
        boolean virtualCat = cat == AdapterFacts.Category.TUNNEL || cat == AdapterFacts.Category.OTHER;
        boolean rootBus = busType != null && busType.equalsIgnoreCase("ROOT");
        return virtualCat || rootBus;
    }

    // ===================== SELLO DE TIEMPO =====================

    // "medido a las HH:mm" A PARTIR DE UN INSTANTE EPOCH-MILLIS; CADENA VACIA SI NO HAY MEDIDA (0)
    static String measuredAt(long epochMs) {
        if (epochMs <= 0) return "";
        return "medido a las " + HM.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()));
    }
}
