package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.backend.Text;
import mx.nexus.diagnosis.backend.Topology.Kind;
import mx.nexus.diagnosis.report.DiagnosisReport.*;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.zip.Deflater;

// PDF 1.4 A4 SIN BIBLIOTECAS NI REFLEXIÓN: FUENTES BASE-14, WINANSI, PAGINACIÓN Y COMPRESIÓN DEFLATE.
// USA LOS VEREDICTOS DEL MODELO; OMITE SECCIONES NULAS Y SEÑALA LAS MEDIDAS SIN RESULTADOS.
public final class PdfReportRenderer {

    // ===================== GEOMETRIA A4 Y ESCALA =====================
    static final double PAGE_W = 595.28, PAGE_H = 841.89, MARGIN = 46;
    static final double CONTENT_W = PAGE_W - 2 * MARGIN;
    static final double BOTTOM = 44, FOOTER_Y = 26, INDENT = 12;
    static final double FIELD_GAP = 7, FIELD_BOTTOM = 2;
    static final double TITLE = 20, SUB = 10, H1 = 13.5, H2 = 11, BODY = 9.3, TBL = 8.6, FOOT = 8, LOG = 7.6;

    // FLUJOS Helvetica/Helvetica-Bold/Courier: LOS TRES SON base-14, NO SE EMPAQUETA NINGUN BINARIO
    static final String F1 = "F1", F2 = "F2", F3 = "F3";

    // COLORES DE IMPRESION (SOBRE PAPEL BLANCO): EL VEREDICTO SIEMPRE VA EN EL TEXTO, EL COLOR SOLO REFUERZA
    static final double[] INK = {0.12, 0.13, 0.17}, MUTED = {0.42, 0.44, 0.5}, ACCENT = {0.13, 0.40, 0.66};
    static final double[] GREEN = {0.15, 0.53, 0.30}, RED = {0.77, 0.22, 0.18}, AMBER = {0.70, 0.50, 0.06};
    static final double[] RULE = {0.80, 0.82, 0.87};


    // NOTA UNICA DE SECCION MEDIDA-PERO-VACIA (LISTA PRESENTE PERO SIN FILAS)
    static final String EMPTY = "Medido sin resultados";

    // ANCHURAS Helvetica (unidades/1000) POR BYTE WinAnsi: DAN UN AJUSTE DE LINEA FIEL SIN METRICAS EXTERNAS
    private static final int[] W = new int[256];

    static {
        int[] a = {278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
                556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
                1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
                667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
                333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
                556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 278};
        for (int i = 0; i < 32; i++) W[i] = 278;
        System.arraycopy(a, 0, W, 32, a.length);
        for (int i = 0x80; i < 0xC0; i++) W[i] = 556;
        for (int i = 0xC0; i <= 0xFF; i++) W[i] = 600;
        W[0x85] = 1000;
        W[0x97] = 1000;
        W[0x96] = 556;
        W[0x95] = 350;
        W[0xA0] = 278;
        W[0xA1] = 333;
        W[0xB0] = 400;
        W[0xB7] = 278;
    }

    private final boolean compress;

    public PdfReportRenderer() {
        this(true);
    }

    // INTERRUPTOR INTERNO: LAS PRUEBAS DESACTIVAN LA COMPRESION PARA LEER LAS CADENAS ESPAÑOLAS EN CRUDO
    PdfReportRenderer(boolean compress) {
        this.compress = compress;
    }

    // GENERA EL PDF COMPLETO DEL REPORTE Y DEVUELVE SUS BYTES.
    public byte[] render(DiagnosisReport r) {
        Doc d = new Doc(compress);
        header(d, r.meta());
        if (r.identity() != null) identity(d, r.identity());
        if (r.multiWan() != null) multiWan(d, r.multiWan());
        if (r.localConfig() != null) localConfig(d, r.localConfig());
        if (r.lan() != null) lan(d, r.lan());
        route(d, r);
        if (r.hardware() != null) hardware(d, r.hardware());
        if (r.dnsChecks() != null) dnsChecks(d, r.dnsChecks());
        if (r.dns() != null) dns(d, r.dns());
        if (r.interference() != null) interference(d, r.interference());
        if (r.topology() != null) topology(d, r.topology());
        if (r.portScan() != null) portScan(d, r.portScan());
        if (r.settings() != null) settings(d, r.settings());
        if (r.events() != null) events(d, r.events());
        if (r.log() != null) log(d, r.log());

        return d.build();
    }

    // NOMBRE DE ARCHIVO PARA EL INSTANTE DADO EN MILISEGUNDOS DESDE EPOCH, CON LA ZONA HORARIA LOCAL.
    public static String suggestedName(long atMillis) {
        return "nexus-diagnosis-report-" + Text.stamp(atMillis) + ".pdf";
    }

    // ===================== CABECERA DEL DOCUMENTO =====================

    private static void header(Doc d, ReportMeta m) {
        d.y -= leading(TITLE) * 0.8;
        d.put(MARGIN, d.y, F2, TITLE, ACCENT, Text.dash(m.app()));
        d.y -= leading(TITLE) * 0.72;
        d.put(MARGIN, d.y, F1, SUB, MUTED, "Reporte de diagnóstico de red");
        d.y -= leading(SUB);
        d.para("Versión: " + Text.dash(m.version()) + "  ·  Equipo: " + Text.dash(m.host()) + "  ·  "
                + Text.dash(m.os()) + "  ·  " + Text.dash(m.arch())
                + "  ·  Java " + Text.dash(m.java()), F1, TBL, MUTED, 0);
        d.para("Generado: " + stamp(d, m.at()), F1, TBL, MUTED, 0);
        double ry = d.y - 2;
        d.rule(MARGIN, ry, PAGE_W - MARGIN, ry);
        d.y = ry - 10;
    }

    // ===================== IDENTIDAD =====================

    private static void identity(Doc d, Identity s) {
        d.heading1("Identidad");
        measured(d, s.at());
        String isp = Text.dash(s.isp());
        if (s.asn() != null) isp += " · AS" + s.asn();
        d.field("ISP", isp, INK);
        d.field("Prefijo ASN", join(s.asnPrefix(), s.asnCountry(), " · "), INK);
        d.field("IP pública v4", Text.dash(s.publicV4()), INK);
        if (s.publicV6() != null) d.field("IP pública v6", s.publicV6(), INK);
        String egress = Text.dash(s.egressIsp());
        if (s.egressAsn() != null) egress += " · AS" + s.egressAsn();
        d.field("Egreso", egress, INK);
        d.field("IP local v4", Text.dash(s.localV4()), INK);
        d.field("Puerta de enlace v4", Text.dash(s.gatewayV4()), INK);
        d.field("Capas NAT privadas", Integer.toString(s.privateLevels()), INK);
        d.field("CGNAT (RFC 6598)", s.cgnat() ? "detectado" : "no detectado", s.cgnat() ? AMBER : GREEN);
        for (CgnatReason c: s.cgnatReasons()) d.bullet("[" + Text.dash(c.code()) + "] " + Text.dash(c.text()));
    }

    // ===================== MULTI-WAN =====================

    private static void multiWan(Doc d, MultiWanAnalysis s) {
        d.heading1("Detección Multi-WAN");
        measured(d, s.at());
        List<String[]> rows = new ArrayList<>();
        for (WanPath path: s.paths()) {
            String connection = Text.dash(path.interfaceName()) + "\nGUID: " + Text.dash(path.guid())
                    + "\nÍndice: " + path.ifIndex();
            String local = "IP local: " + Text.dash(path.localIp()) + "\nPuerta de enlace: "
                    + Text.dash(path.gateway());
            String coverage = "Intentos/respuestas: " + path.attempted() + "/" + path.answered()
                    + "\nDestinos: " + path.destinations() + " · Confirmados: " + path.confirmed()
                    + "\nCobertura suficiente: " + yesNo(path.sufficient())
                    + " · Egreso múltiple: " + yesNo(path.multipleEgress());
            List<String> exits = new ArrayList<>();
            for (WanExit exit: path.exits())
                exits.add((exit.localIp().isBlank() ? "Local no observable" : Text.dash(exit.localIp())) + " → "
                        + Text.dash(exit.publicIp()) + " · " + exit.flows() + " flujos · "
                        + (exit.confirmedAt() > 0 ? "confirmada" : "provisional") + " · " + exit.freshness().toLowerCase());
            rows.add(new String[]{connection, local, coverage, list(exits)});
        }
        d.table(new String[]{"Interfaz", "Ruta local", "Cobertura", "Salidas públicas"},
                new double[]{0.25, 0.22, 0.31, 0.22}, rows, "Sin conexiones candidatas · " + EMPTY);
    }

    // ===================== CONFIGURACION LOCAL =====================

    private static void localConfig(Doc d, LocalConfig s) {
        d.heading1("Configuración local");
        measured(d, s.at());
        d.field("Adaptador activo", Text.dash(s.primaryAdapter()), INK);
        d.field("Puerta de enlace", join(s.gatewayV4(), s.gatewayV6(), " · "), INK);
        d.field("MTU (v4 / v6)", s.mtuV4() + " / " + s.mtuV6(), INK);
        d.field("DNS", s.dnsServers().isEmpty() ? "—" : String.join(", ", s.dnsServers()), INK);
        if (s.defaultRouteConflictV4()) d.field("Ruta por defecto", "conflicto: varias v4 con distinto salto", AMBER);

        d.heading2("Adaptadores");
        List<String[]> rows = new ArrayList<>();
        for (Adapter a: s.adapters()) {
            String identity = Text.dash(a.friendly()) + "\n" + Text.dash(a.description()) + "\nMAC: "
                    + Text.dash(a.mac());
            String link = "Categoría: " + categoryWord(a.category()) + " [" + Text.dash(a.category()) + "]"
                    + " · Estado: " + (a.up() ? "activo" : "inactivo")
                    + "\nEnlace TX/RX: " + rate(a.txSpeed()) + " / " + rate(a.rxSpeed())
                    + "\nMTU IPv4/IPv6: " + a.mtuV4() + " / " + a.mtuV6()
                    + " · Métrica IPv4/IPv6: " + a.ipv4Metric() + " / " + a.ipv6Metric();
            String network = "DHCP IPv4: " + Text.dash(a.dhcpV4()) + " · Sufijo DNS: " + Text.dash(a.dnsSuffix())
                    + "\nPuertas IPv4/IPv6: " + join(a.gatewayV4(), a.gatewayV6(), " / ")
                    + "\nIPv4: " + list(a.ipv4()) + "\nIPv6: " + list(a.ipv6())
                    + "\nDNS IPv4: " + list(a.dnsV4()) + "\nDNS IPv6: " + list(a.dnsV6())
                    + (a.defaultV4Disabled() || a.defaultV6Disabled() ? "\nSalida predeterminada restringida por Windows: "
                    + (a.defaultV4Disabled() ? "IPv4 " : "") + (a.defaultV6Disabled() ? "IPv6" : "") : "");
            rows.add(new String[]{identity, link + "\n" + network});
        }
        d.table(new String[]{"Adaptador", "Detalle técnico"}, new double[]{0.28, 0.72}, rows, "Sin adaptadores");

        d.heading2("Rutas");
        List<String[]> rt = new ArrayList<>();
        for (Route r: s.routes()) {
            rt.add(new String[]{r.destPrefix() + "/" + r.prefixLen(), Text.dash(r.nextHop()),
                    Long.toString(r.metric()), Integer.toString(r.ifIndex()),
                    "Predeterminada: " + yesNo(r.isDefault()) + "\nBucle local: " + yesNo(r.loopback())});
        }
        d.table(new String[]{"Destino", "Salto", "Métrica", "Interfaz", "Tipo"},
                new double[]{0.27, 0.25, 0.12, 0.12, 0.24}, rt, "Sin rutas");
    }

    // ===================== ANOMALIAS DE LA LAN =====================

    private static void lan(Doc d, Lan s) {
        d.heading1("Anomalías de la LAN — Ethernet / Wi-Fi");
        measured(d, s.at());
        d.field("Estado agregado", levelCode(s.level()), stateColor(s.level()));

        d.heading2("Asignación IPv4 y puerta de enlace");
        List<String[]> access = new ArrayList<>();
        for (LanAccess value: s.access()) {
            String medium = ("WIFI".equals(value.category()) ? "Wi-Fi" : "Ethernet")
                    + (value.primary() ? " · ruta activa" : "");
            String adapter = medium + " [" + Text.dash(value.category()) + "]\n" + Text.dash(value.adapter())
                    + " · índice " + value.ifIndex();
            String address = "IPv4: " + Text.dash(value.ipv4())
                    + "\nAsignación: " + (value.dhcpEnabled() ? "automática" : "estática")
                    + "\nServidor DHCP: " + Text.dash(value.dhcpServer());
            String gateway = "Puerta: " + Text.dash(value.gateway())
                    + "\nComprobada: " + stamp(d, value.gatewayCheckedAt());
            String status = "DHCP: " + levelCode(value.dhcpLevel()) + "\n" + Text.dash(value.dhcpReason())
                    + "\nPuerta: " + levelCode(value.gatewayLevel()) + "\n" + Text.dash(value.gatewayReason());
            access.add(new String[]{adapter, address, gateway, status});
        }
        d.table(new String[]{"Interfaz", "Asignación", "Puerta de enlace", "Estados y evidencia"},
                new double[]{0.20, 0.23, 0.22, 0.35}, access,
                "Sin interfaces Ethernet/Wi-Fi conectadas");

        d.heading2("Respondedores DHCP");
        Dhcp dhcp = s.dhcp();
        if (dhcp == null) {
            d.para("Sondeo DHCP no medido", F1, BODY, MUTED, 0);
        } else {
            int count = dhcp.responders().size();
            String result;
            if (!dhcp.attempted()) result = "sondeo no ejecutado";
            else if (dhcp.error() != null && !dhcp.error().isBlank()) result = "inconcluso · " + dhcp.error();
            else if (count == 0) result = "0 respondedores · resultado inconcluso";
            else if (count == 1) result = "1 respondedor observado";
            else if (dhcp.configurationsDiffer()) result = count + " respondedores con configuraciones diferentes";
            else result = count + " respondedores con configuración coincidente";
            d.field("Resultado", result, stateColor(dhcp.level()));
            d.field("Indicadores", "Intentado: " + yesNo(dhcp.attempted())
                    + " · Configuraciones diferentes: " + yesNo(dhcp.configurationsDiffer())
                    + " · Conflicto de identidad: " + yesNo(dhcp.identityConflict())
                    + " · Estado: " + levelCode(dhcp.level()), stateColor(dhcp.level()));
            d.field("Auditoría DHCP", stamp(d, dhcp.at()), MUTED);
            d.field("Error técnico", Text.dash(dhcp.error()), dhcp.error() != null && !dhcp.error().isBlank() ? RED : MUTED);
            if (dhcp.identityConflict()) d.field("Identidad DHCP",
                    "un identificador de servidor respondió con huellas de configuración incompatibles", RED);
            List<String[]> rows = new ArrayList<>();
            for (DhcpResponder server: dhcp.responders()) {
                String source = "Identificador: " + Text.dash(server.serverId())
                        + "\nOrigen: " + Text.dash(server.source());
                String options = "Dirección ofrecida: " + Text.dash(server.offeredIp())
                        + "\nMáscara: " + Text.dash(server.subnetMask()) + " · Puerta: " + Text.dash(server.gateway())
                        + "\nDNS: " + list(server.dns()) + " · Dominio: " + Text.dash(server.domain())
                        + "\nBúsqueda: " + Text.dash(server.search()) + " · WPAD: " + Text.dash(server.wpad())
                        + "\nRutas: " + list(server.routes()) + "\nConcesión: " + server.leaseSeconds() + " s";
                rows.add(new String[]{source, options});
            }
            d.table(new String[]{"Respondedor", "Configuración anunciada"}, new double[]{0.27, 0.73}, rows,
                    count == 0 ? "Sin respuesta DHCP · resultado inconcluso" : "");
        }

        d.heading2("Tráfico y presión de capa 2");
        List<String[]> traffic = new ArrayList<>();
        LanTraffic worst = null;
        int worstRank = -1;
        for (LanTraffic value: s.traffic()) {
            int rank = switch (value.level() == null ? "UNKNOWN" : value.level()) {
                case "DANGER" -> 3;
                case "WARNING" -> 2;
                case "UNKNOWN" -> 1;
                default -> 0;
            };
            if (rank > worstRank) {
                worst = value;
                worstRank = rank;
            }
            String adapter = Text.dash(value.adapter()) + " · índice " + value.ifIndex() + "\n"
                    + levelCode(value.level()) + " · ventana " + value.sampleMs() + " ms";
            String rates = "Total entrada/salida: " + bitRate(value.inBps()) + " / " + bitRate(value.outBps())
                    + " · " + value.inPps() + " / " + value.outPps() + " pps\n"
                    + "Utilización entrada/salida: " + fmt(value.inUtilizationPct()) + "% / "
                    + fmt(value.outUtilizationPct()) + "%\nDifusión entrada/salida: " + bitRate(value.inBroadcastBps()) + " / "
                    + bitRate(value.outBroadcastBps()) + "\nMulticast entrada/salida: "
                    + bitRate(value.inMulticastBps()) + " / " + bitRate(value.outMulticastBps())
                    + "\nNo unicast entrada/salida: " + value.inNonUnicastPps() + " / "
                    + value.outNonUnicastPps() + " pps";
            String ratios = "Errores entrada/salida: " + value.inErrorPps() + " / " + value.outErrorPps()
                    + " pps · descartes: " + value.inDiscardPps() + " / " + value.outDiscardPps()
                    + " pps · protocolos desconocidos: " + value.inUnknownPps() + " pps\n"
                    + "NDIS: pausado=" + yesNo(value.paused()) + " · sin autenticar="
                    + yesNo(value.notAuthenticated()) + " · bajo consumo=" + yesNo(value.lowPower()) + "\n"
                    + fmt(value.nonUnicastPct()) + "% no unicast · " + fmt(value.broadcastPct())
                    + "% difusión · " + fmt(value.broadcastPartPct()) + "% porción de difusión\n"
                    + Text.dash(value.reason());
            traffic.add(new String[]{adapter, rates, ratios});
        }
        if (worst != null) d.field("Peor muestra", Text.dash(worst.reason()), stateColor(worst.level()));
        d.table(new String[]{"Interfaz y muestra", "Tasas", "Proporciones y evidencia"},
                new double[]{0.24, 0.38, 0.38}, traffic,
                "Sin interfaces medidas · " + EMPTY);

        d.heading2("Conflictos IP / DAD / ARP");
        d.field("Estado", levelCode(s.conflictLevel()), stateColor(s.conflictLevel()));
        d.field("Detalle", Text.dash(s.conflictReason()), stateColor(s.conflictLevel()));
        List<String[]> conflicts = new ArrayList<>();
        for (LanConflict conflict: s.conflicts()) {
            conflicts.add(new String[]{Text.dash(conflict.adapter()) + " · índice " + conflict.ifIndex(),
                    Text.dash(conflict.ip()), levelCode(conflict.level()),
                    conflict.macs().isEmpty() ? "—" : String.join(", ", conflict.macs()),
                    Text.dash(conflict.evidence())});
        }
        d.table(new String[]{"Interfaz", "IP", "Nivel", "MAC observadas", "Evidencia"},
                new double[]{0.16, 0.16, 0.10, 0.25, 0.33}, conflicts, Text.dash(s.conflictReason()));
    }

    // ===================== RUTA Y ENLACE (SECCIONES PLANAS AGRUPADAS) =====================

    private static void route(Doc d, DiagnosisReport r) {
        if (r.ping() == null && r.trace() == null && r.bufferbloat() == null && r.bandwidth() == null
                && r.pmtu() == null && r.dualStack() == null) return;
        d.heading1("Ruta y enlace");
        if (r.ping() != null) ping(d, r.ping());
        if (r.trace() != null) trace(d, r.trace());
        if (r.bufferbloat() != null) bufferbloat(d, r.bufferbloat());
        if (r.bandwidth() != null) bandwidth(d, r.bandwidth());
        if (r.pmtu() != null) pmtu(d, r.pmtu());
        if (r.dualStack() != null) dualStack(d, r.dualStack());
    }

    private static void ping(Doc d, Ping s) {
        d.heading2("Ping");
        measured(d, s.at());
        d.field("Destino", Text.dash(s.host()) + " (" + Text.dash(s.family()) + ")", INK);
        d.field("RTT últ / mín / prom / máx", s.last() + " / " + s.min() + " / " + s.avg() + " / " + s.max() + " ms", INK);
        d.field("Jitter", s.jitter() + " ms", INK);
        d.field("Pérdida", s.loss() + " %", s.loss() > 0 ? AMBER : GREEN);
        List<String> samples = new ArrayList<>(s.series().size());
        for (int i = 0; i < s.series().size(); i++) samples.add(i + ":" + fmt(s.series().get(i)) + " ms");
        d.field("Serie RTT", list(samples), INK);
    }

    private static void trace(Doc d, Trace s) {
        d.heading2("Traceroute");
        measured(d, s.at());
        d.field("Destino", Text.dash(s.host()) + " (" + Text.dash(s.family()) + ")", INK);
        if (s.legs().size() > 1) {
            for (var leg: s.legs()) {
                d.heading2(leg.label());
                d.field("Ruta", leg.source() + " → " + leg.target(), INK);
                d.field("Alcance", leg.detail(), INK);
                List<String[]> rows = new ArrayList<>();
                for (var hop: leg.hops()) rows.add(new String[]{Integer.toString(hop.n()),
                        hop.ok() ? hop.ip() : "· · ·", hop.ok() ? hop.ms() : "sin respuesta"});
                d.table(new String[]{"TTL", "IP", "Estado"}, new double[]{0.08, 0.46, 0.46}, rows, "Sin evidencia del tramo");
            }
            return;
        }
        boolean anyHost = false;
        for (TraceHop h: s.hops())
            if (h.host() != null && !h.host().isBlank()) {
                anyHost = true;
                break;
            }
        List<String[]> rows = new ArrayList<>();
        for (TraceHop h: s.hops()) {
            String ip = h.ok() ? Text.dash(h.ip()) : "· · ·";
            String est = h.ok() ? "respondió " + Text.dash(h.ms()) : "sin respuesta";
            rows.add(anyHost ? new String[]{Integer.toString(h.n()), ip, Text.dash(h.host()), est}
                    : new String[]{Integer.toString(h.n()), ip, est});
        }
        if (anyHost) {
            d.table(new String[]{"#", "IP", "Host", "Estado"}, new double[]{0.07, 0.31, 0.34, 0.28}, rows,
                    "Sin saltos registrados · " + EMPTY);
        } else {
            d.table(new String[]{"#", "IP", "Estado"}, new double[]{0.08, 0.46, 0.46}, rows,
                    "Sin saltos registrados · " + EMPTY);
        }
    }

    private static void bufferbloat(Doc d, Bufferbloat s) {
        d.heading2("Bufferbloat");
        measured(d, s.at());
        d.field("Nota Waveform", Text.dash(s.grade()), stateColor(s.gradeState()));
        d.field("Línea base", s.baselineMs() + " ms", INK);
        d.field("Hinchazón", "bajada " + s.downBloatMs() + " ms · subida " + s.upBloatMs() + " ms", INK);
        String p95 = "bajada " + s.p95Down() + " ms" + (s.upPresent() ? " · subida " + s.p95Up() + " ms" : "");
        d.field("p95 bajo carga", p95, INK);
        d.field("Muestra de subida", s.upPresent() ? "presente" : "ausente", s.upPresent() ? INK : MUTED);
    }

    private static void bandwidth(Doc d, Bandwidth s) {
        d.heading2("Ancho de banda");
        measured(d, s.at());
        d.field("Servidor", Text.dash(s.server()) + " (" + Text.dash(s.family()) + ")", INK);
        d.field("Prueba completada", yesNo(s.ok()), s.ok() ? GREEN : RED);
        if (s.ok()) {
            d.field("Descarga", Text.dash(s.dlRate()), GREEN);
            d.field("Subida", Text.dash(s.ulRate()), GREEN);
            d.field("Jitter", s.jitterMs() != null ? Math.round(s.jitterMs()) + " ms" : "—", INK);
        } else {
            d.field("Estado", "error", RED);
            d.field("Motivo", Text.dash(s.reason()), RED);
        }
        d.field("Valores crudos", "Descarga: " + number(s.dlMbps()) + " Mbps · Subida: "
                + number(s.ulMbps()) + " Mbps · Jitter: " + number(s.jitterMs()) + " ms\nMotivo: "
                + Text.dash(s.reason()), INK);
    }

    private static void pmtu(Doc d, Pmtu s) {
        d.heading2("MTU de ruta");
        measured(d, s.at());
        d.field("Destino", Text.dash(s.target()), INK);
        String v = (s.mtu() > 0 ? s.mtu() + " · " : "") + Text.dash(s.verdictText());
        d.field("MTU de ruta", v, stateColor(s.state()));
        d.field("Evidencia", Text.dash(s.reason()), stateColor(s.state()));
        d.field("Códigos", "Veredicto: " + Text.dash(s.verdict()) + " · Estado: " + Text.dash(s.state()), MUTED);
        d.field("MTU adaptador", "v4 " + s.mtuV4() + " · v6 " + s.mtuV6(), INK);
        if (s.pppoeHint() != null) d.field("PPPoE", s.pppoeHint(), AMBER);
    }

    private static void dualStack(Doc d, DualStack s) {
        d.heading2("Doble pila / IPv6");
        measured(d, s.at());
        d.field("Doble pila", Text.dash(s.verdictText()), stateColor(s.state()));
        d.field("Códigos", "Doble pila: " + Text.dash(s.verdict()) + " [" + Text.dash(s.state())
                + "] · Happy Eyeballs: " + Text.dash(s.eyeVerdict()) + " [" + Text.dash(s.eyeState()) + "]", MUTED);
        d.field("Señales IPv6", "global " + (s.hasGlobalV6() ? "sí" : "no") + " · puerta " + (s.hasV6Gateway() ? "sí" : "no")
                + " · DNS " + (s.hasV6Dns() ? "sí" : "no") + " · egreso " + (s.v6Egress() ? "sí" : "no"), INK);
        d.field("Happy Eyeballs", Text.dash(s.eyeText()), stateColor(s.eyeState()));
        d.field("Tiempos", "IPv4 " + s.v4AvgMs() + " ms · IPv6 " + s.v6AvgMs() + " ms (IPv4 correctas: " + s.v4Ok()
                + " · IPv6 correctas: " + s.v6Ok() + "/" + s.v6Resolved() + ")", INK);
        List<String[]> rows = new ArrayList<>();
        for (EyeRace r: s.races()) rows.add(new String[]{Text.dash(r.host()), legText(r.v4()), legText(r.v6())});
        d.table(new String[]{"Host", "IPv4", "IPv6"}, new double[]{0.34, 0.33, 0.33}, rows,
                "Sin carreras registradas · " + EMPTY);
    }

    private static String legText(EyeLeg l) {
        if (l == null) return "—";
        return Text.dash(l.text()) + " [" + Text.dash(l.state()) + "]\nDirección: " + Text.dash(l.addr())
                + "\nResuelta: " + yesNo(l.resolved()) + " · Conectada: " + yesNo(l.connected())
                + " · TCP: " + l.connectMs() + " ms\nTLS: " + yesNo(l.tls()) + " · " + l.tlsMs()
                + " ms · Bloqueo TLS: " + yesNo(l.tlsStall());
    }

    // ===================== HARDWARE =====================

    private static void hardware(Doc d, Hardware s) {
        d.heading1("Hardware");
        measured(d, s.at());
        Nic n = s.nic();
        d.heading2("NIC — hardware y controlador");
        if (n == null) {
            d.para("Sin datos del NIC activo", F1, BODY, MUTED, 0);
        } else {
            d.field("NIC", "Nombre: " + Text.dash(n.friendly()) + " · Descripción: " + Text.dash(n.description()), INK);
            d.field("Categoría", categoryWord(n.category()) + " [" + Text.dash(n.category()) + "] · Activo: "
                    + yesNo(n.up()), INK);
            d.field("Enlace TX/RX", rate(n.txSpeed()) + " / " + rate(n.rxSpeed()), INK);
            d.field("Medio", stateWord(n.mediaState()) + " [" + Text.dash(n.mediaState())
                    + "] · código " + n.mediaConnectState(), stateColor(n.mediaState()));
            String drv = join(join(n.driverProvider(), n.driverVersion(), " "), n.driverDate(), " · ");
            d.field("Controlador", drv + " · año " + n.driverYear() + " · desactualizado: "
                    + yesNo(n.driverOutdated()) + " [" + Text.dash(n.driverState()) + "]", stateColor(n.driverState()));
            d.field("Problema", Text.dash(n.problemText()) + " · código " + n.problemCode(),
                    n.problemCode() > 0 ? RED : INK);
            d.field("Contadores", "errores entrada/salida " + n.inErrors() + "/" + n.outErrors()
                    + " · descartes entrada/salida " + n.inDiscards() + "/" + n.outDiscards(), stateColor(n.counterState()));
            d.field("Tasas de contadores", "errores entrada/salida " + n.inErrorsPerSec() + "/"
                            + n.outErrorsPerSec() + " por s · descartes entrada/salida " + n.inDiscardsPerSec() + "/"
                            + n.outDiscardsPerSec() + " por s [" + Text.dash(n.counterState()) + "]",
                    stateColor(n.counterState()));
        }

        Wifi w = s.wifi();
        d.heading2("Wi-Fi — radio y congestión");
        if (w == null || !w.present()) {
            d.para("Sin radio Wi-Fi en el equipo", F1, BODY, MUTED, 0);
            return;
        }
        d.field("Estado de radio", "Presente: " + yesNo(w.present()) + " · Conectada: " + yesNo(w.connected()), INK);
        d.field("Conexión", w.connected()
                ? Text.dash(w.ssid()) + " · BSSID " + Text.dash(w.bssid()) + " · " + Text.dash(w.phy())
                  + " · " + w.signalPct() + "%" : "no asociado", INK);
        d.field("Enlace", "RX " + w.rxKbps() + " / TX " + w.txKbps() + " kbps", INK);
        d.field("Seguridad", join(w.auth(), w.cipher(), " "), INK);
        d.field("Canal", w.channel() + " (" + Text.dash(w.band()) + ")", INK);
        d.field("Ocupación del canal", w.contention() + " emisores estimados competidores",
                stateColor(w.congestionState()));
        List<String[]> scan = new ArrayList<>();
        for (WifiAp sc: w.scan()) {
            List<String> bands = new ArrayList<>();
            for (WifiBand band: sc.bands()) {
                bands.add(Text.dash(band.band()) + ": " + band.rssiDbm() + " dBm · canales "
                        + intList(band.channels()));
            }
            String ssids = sc.ssids().isEmpty() ? "—" : String.join(" / ", sc.ssids());
            scan.add(new String[]{ssids, list(sc.bssids()), sc.rssiDbm() + " dBm", list(bands)});
        }
        d.table(new String[]{"SSID", "BSSID", "RSSI agregado", "Bandas, RSSI y canales"},
                new double[]{0.23, 0.25, 0.16, 0.36}, scan, "Sin APs visibles");
    }

    // ===================== SALUD DE DNS =====================

    private static void dnsChecks(Doc d, DnsChecks s) {
        d.heading1("Comprobación DNS");
        measured(d, s.at());
        d.field("Nombre de host", Text.dash(s.hostname()), INK);
        List<String[]> rows = new ArrayList<>();
        for (DnsMeasurement resolver: s.resolvers()) {
            String identity = Text.dash(resolver.name()) + "\n" + Text.dash(resolver.ip())
                    + "\nMedido: " + stamp(d, resolver.at());
            String records = "Respuestas: " + resolver.ok() + "/" + resolver.total()
                    + "\nPromedio: " + (resolver.averageMs() != null ? Text.ms(resolver.averageMs()) : "—");
            String dnssec = "Latencia: " + (resolver.dnssecMs() >= 0 ? Text.ms(resolver.dnssecMs()) : "—")
                    + "\nBandera AD: " + yesNo(resolver.ad()) + " · SERVFAIL: " + yesNo(resolver.dnssecFail());
            rows.add(new String[]{identity, records, dnssec});
        }
        d.table(new String[]{"Resolver", "Registros", "DNSSEC"}, new double[]{0.34, 0.28, 0.38}, rows,
                "Sin comprobaciones DNS · " + EMPTY);
    }

    private static void dns(Doc d, Dns s) {
        d.heading1("Salud de DNS");
        measured(d, s.at());
        d.field("Nombre de host comprobado", Text.dash(s.hostname()), INK);
        d.field("Manipulación", s.manipulation() ? "detectada" : "no detectada", s.manipulation() ? RED : GREEN);
        d.field("DoH (peor caso)", levelCode(s.dohAggregate()), stateColor(s.dohAggregate()));
        d.field("DoT (peor caso)", levelCode(s.dotAggregate()), stateColor(s.dotAggregate()));
        d.field("DNSSEC (peor caso)", levelCode(s.dnssecAggregate()), stateColor(s.dnssecAggregate()));
        boolean redirected = false;
        for (DnsResolver resolver: s.resolvers()) redirected |= resolver.dns53Intercepted();
        String channelAggregate = redirected && "NEUTRAL".equals(s.leaksAggregate())
                ? "informativo: redirección DNS/53 observada [NEUTRAL]" : levelCode(s.leaksAggregate());
        d.field("Canal DNS (peor caso)", channelAggregate, stateColor(s.leaksAggregate()));
        List<String[]> rows = new ArrayList<>();
        for (DnsResolver r: s.resolvers()) {
            String identity = Text.dash(r.name()) + "\n" + Text.dash(r.ip()) + "\nMedido: " + stamp(d, r.at());
            String evidence = "Secuestro: " + yesNo(r.hijack()) + " · Divergente: " + yesNo(r.divergent())
                    + "\nDNS/53 Interceptado: " + yesNo(r.dns53Intercepted()) + " · no atribuible: "
                    + yesNo(r.dns53Untrusted()) + "\nArchivo hosts: " + (r.hostsShadowed() ? "sombreado" : "limpio");
            String channel = "NEUTRAL".equals(r.leaksState()) && r.dns53Intercepted()
                    ? "informativo: redirección DNS/53 observada [NEUTRAL]" : levelCode(r.leaksState());
            String protocols = "DoH: " + probeWord(r.doh()) + " [" + Text.dash(r.doh()) + " / "
                    + Text.dash(r.dohState()) + "]\nDoT: " + probeWord(r.dot()) + " [" + Text.dash(r.dot())
                    + " / " + Text.dash(r.dotState()) + "]\nDNSSEC valida/aplica: "
                    + yesNo(r.dnssecValidates()) + " / " + yesNo(r.dnssecEnforces()) + " ["
                    + Text.dash(r.dnssecState()) + "]\nCanal DNS: " + channel;
            rows.add(new String[]{identity, evidence, protocols});
        }
        d.table(new String[]{"Servidor", "Evidencia de manipulación", "Protocolos y estados"},
                new double[]{0.24, 0.34, 0.42}, rows, "Sin servidores DNS · " + EMPTY);
    }

    // ===================== INTERFERENCIA =====================

    private static void interference(Doc d, Interference s) {
        d.heading1("Interferencia");
        measured(d, s.at());

        d.heading2("Interceptación TLS");
        d.field("Veredicto", Text.dash(s.tlsText()), INK);
        d.field("Estado técnico", Text.dash(s.tlsOverall()) + " · Severidad: " + Text.dash(s.tlsSeverity()), MUTED);
        if (s.flaggedHosts() != null && !s.flaggedHosts().isEmpty())
            d.field("Hosts marcados", String.join(", ", s.flaggedHosts()), AMBER);
        List<String[]> chains = new ArrayList<>();
        for (TlsChainRow c: s.chains()) {
            String result = Text.dash(c.stateText()) + " [" + Text.dash(c.state()) + "]\n" + Text.dash(c.detail());
            String leaf = "Sujeto: " + Text.dash(c.leafSubject()) + "\nEmisor: " + Text.dash(c.leafIssuer())
                    + "\nOrganización: " + Text.dash(c.leafIssuerOrg());
            String chain = "Longitud: " + c.chainLen() + "\nSuperior: " + Text.dash(c.topSubject())
                    + "\nEmisor superior: " + Text.dash(c.topIssuer()) + "\nProtocolo: "
                    + Text.dash(c.protocol()) + "\nCifrado: " + Text.dash(c.cipher())
                    + "\nAncla: " + Text.dash(c.anchor());
            chains.add(new String[]{Text.dash(c.host()), result, leaf, chain});
        }
        d.table(new String[]{"Host", "Resultado", "Certificado hoja", "Cadena y transporte"},
                new double[]{0.18, 0.24, 0.28, 0.30}, chains, "Sin cadenas TLS · " + EMPTY);

        if (s.roots() != null) {
            Roots ro = s.roots();
            d.heading2("Almacén de raíces");
            d.field("Veredicto", Text.dash(ro.text()) + " [" + Text.dash(ro.overall()) + "]", stateColor(ro.overall()));
            d.field("Totales por almacén", "Equipo local: " + ro.lmTotal() + " · Usuario actual: " + ro.cuTotal(), INK);
            d.field("Fuera de referencia", Integer.toString(ro.outsideBaseline()), INK);
            d.field("Caducadas", Integer.toString(ro.expired()), INK);
            d.field("Instaladas por usuario", Integer.toString(ro.userInstalled()), ro.userInstalled() > 0 ? RED : GREEN);
            d.field("Sospechosas", Integer.toString(ro.suspicious()), ro.suspicious() > 0 ? RED : GREEN);
            List<String[]> certs = new ArrayList<>();
            for (RootCert c: ro.suspiciousCerts()) {
                certs.add(new String[]{Text.dash(c.store()), Text.dash(c.subject()), Text.dash(c.issuer()),
                        Text.dash(c.thumbprint()), "Autofirmado: " + yesNo(c.selfSigned())
                        + "\nCaducado: " + yesNo(c.expired())});
            }
            if (!certs.isEmpty()) d.table(new String[]{"Almacén", "Sujeto", "Emisor", "Huella", "Indicadores"},
                    new double[]{0.12, 0.24, 0.24, 0.25, 0.15}, certs, "");
        }

        d.heading2("Proxy / PAC / WPAD");
        d.field("Proxy", Text.dash(s.proxyText()) + " [" + Text.dash(s.proxyState()) + "]", stateColor(s.proxyState()));
        d.field("WPAD", Text.dash(s.wpadText()) + " [" + Text.dash(s.wpadState()) + "] · Resuelve: "
                + yesNo(s.wpadResolves()), stateColor(s.wpadState()));
        d.field("Sonda PAC", Text.dash(s.pacProbe()), INK);
        List<String[]> px = new ArrayList<>();
        for (Proxy p: s.proxies()) {
            px.add(new String[]{Text.dash(p.source()), "Activo: " + yesNo(p.enabled()) + "\nDetección automática: "
                    + yesNo(p.autoDetect()), Text.dash(p.server()), Text.dash(p.bypass()), Text.dash(p.pacUrl())});
        }
        if (!px.isEmpty()) d.table(new String[]{"Origen", "Opciones", "Servidor", "Exclusiones", "PAC"},
                new double[]{0.14, 0.21, 0.22, 0.21, 0.22}, px, "");

        d.heading2("Servicios de red");
        d.field("Veredicto", Text.dash(s.serviceText()) + " [" + Text.dash(s.serviceState()) + "]",
                stateColor(s.serviceState()));
        List<String[]> svc = new ArrayList<>();
        for (Service v: s.services())
            svc.add(new String[]{Text.dash(v.name()), Text.dash(v.display()),
                    Text.dash(v.stateText()) + " [" + Text.dash(v.state()) + "]\nEn ejecución: " + yesNo(v.running())
                            + " · Detenido: " + yesNo(v.stopped()) + " · Automático: " + yesNo(v.automatic())});
        d.table(new String[]{"Servicio", "Descripción", "Estado y banderas"},
                new double[]{0.20, 0.34, 0.46}, svc, "Sin servicios · " + EMPTY);

        d.heading2("ETW / diagnóstico profundo");
        d.field("ETW (capacidad)", Text.dash(s.etwText()) + " [" + Text.dash(s.etwState()) + "] · Disponible: "
                + yesNo(s.etwAvailable()), stateColor(s.etwState()));
        d.field("Detalle ETW", Text.dash(s.etwReason()), MUTED);
        if (s.deep() != null) {
            Deep dp = s.deep();
            measured(d, dp.at());
            d.field("Motor WFP", Text.dash(dp.text()) + " [" + Text.dash(dp.state()) + "]\nAbierto: "
                    + yesNo(dp.wfpEngineOpened()) + " · Código: " + dp.wfpCode(), deepColor(dp.state()));
            if (dp.bridge() != null) {
                BridgeRisk bridge = dp.bridge();
                d.field("Puente Ethernet / Wi-Fi", Text.dash(bridge.text()) + " [" + Text.dash(bridge.state())
                        + "]\n" + Text.dash(bridge.reason()) + "\nEthernet activo: " + yesNo(bridge.ethernetActive())
                        + " · Wi-Fi activo: " + yesNo(bridge.wifiActive()) + " · Misma subred: "
                        + yesNo(bridge.sameSubnet()) + "\nPuente: " + measuredFlag(bridge.bridgeMeasured(), bridge.bridgePresent())
                        + " · ICS: " + measuredFlag(bridge.sharingMeasured(), bridge.sharingEnabled())
                        + " · Reenvío IP: " + measuredFlag(bridge.forwardingMeasured(), bridge.forwardingEnabled()),
                        stateColor(bridge.state()));
                List<String[]> relay = new ArrayList<>();
                for (String value: bridge.ethernet()) relay.add(new String[]{"Ethernet", value});
                for (String value: bridge.wifi()) relay.add(new String[]{"Wi-Fi", value});
                for (String value: bridge.bridges()) relay.add(new String[]{"Puente", value});
                for (String value: bridge.sharedConnections()) relay.add(new String[]{"ICS", value});
                for (String value: bridge.forwardingInterfaces()) relay.add(new String[]{"Reenvío IP", value});
                if (!relay.isEmpty()) d.table(new String[]{"Superficie", "Interfaz / evidencia"},
                        new double[]{0.22, 0.78}, relay, "");
            }
            d.field("Filtros WFP (ALE)", Text.dash(dp.filtersText()) + " [" + Text.dash(dp.filtersState())
                            + "]\nAbiertos: " + yesNo(dp.filtersOpened()) + " · Total: " + dp.filtersTotal()
                            + " · Bloqueos: " + dp.filtersBlocking() + " · Acotados: " + yesNo(dp.filtersCapped()),
                    stateColor(dp.filtersState()));
            List<String[]> fp = new ArrayList<>();
            for (DeepProvider p: dp.filterProviders())
                fp.add(new String[]{Text.dash(p.name()), String.valueOf(p.blocking())});
            if (!fp.isEmpty()) d.table(new String[]{"Proveedor con filtros de bloqueo en capas ALE", "Bloqueos"},
                    new double[]{0.8, 0.2}, fp, "");
            d.field("Muestra ETW", Text.dash(dp.etwText()) + " [" + Text.dash(dp.etwState())
                    + "]\nIniciada: " + yesNo(dp.etwStarted()) + " · Proveedor habilitado: "
                    + yesNo(dp.etwProviderEnabled()) + " · Duración: " + dp.etwElapsedMs()
                    + " ms · Búferes escritos: " + dp.etwBuffersWritten() + " · Eventos perdidos: "
                    + dp.etwEventsLost() + " · Código: " + dp.etwCode(), stateColor(dp.etwState()));
            d.field("Eventos ETW", Text.dash(dp.etwEventsText()) + " [" + Text.dash(dp.etwEventsState())
                    + "]\nIniciados: " + yesNo(dp.etwEventsStarted()) + " · Mapeados: "
                    + yesNo(dp.etwEventsMapped()) + " · Vistos: " + dp.etwEventsSeen()
                    + " · Retransmisiones: " + dp.etwRetrans() + " · RST entrada/salida: "
                    + dp.etwRstIn() + "/" + dp.etwRstOut() + " · Fallos de conexión: "
                    + dp.etwConnFail() + " · Código: " + dp.etwEventsCode(), stateColor(dp.etwEventsState()));
        }
    }

    private static String measuredFlag(boolean measured, boolean enabled) {
        return measured ? yesNo(enabled) : "Sin verificar";
    }

    // ===================== TOPOLOGIA =====================

    private static void topology(Doc d, Topology s) {
        d.heading1("Dispositivos en la red local");
        d.field("Actualización del inventario", stamp(d, s.at()), MUTED);
        if (s.subnets().isEmpty()) {
            d.para(EMPTY, F1, BODY, MUTED, 0);
            return;
        }
        Map<String, SubnetNode> byId = new LinkedHashMap<>();
        for (SubnetNode subnet: s.subnets()) byId.put(subnet.id(), subnet);
        for (SubnetNode sub: s.subnets()) {
            if (sub.kind() == Kind.TRANSIT) continue;
            List<String> ancestry = new ArrayList<>();
            Set<String> visited = new HashSet<>();
            SubnetNode ancestor = sub;
            while (ancestor != null && visited.add(ancestor.id())) {
                ancestry.addFirst(Text.dash(ancestor.label()));
                ancestor = byId.get(ancestor.parentId());
            }
            String heading = String.join(" -> ", ancestry);
            if (sub.cidr() != null && !sub.cidr().isBlank()) heading += "  ·  " + sub.cidr();
            d.heading2(heading);
            if (sub.kind() == Kind.WAN) d.field("Origen", "Rutas observadas", MUTED);
            if (sub.coverage() != null && !sub.coverage().isBlank()) d.para(sub.coverage(), F1, TBL, MUTED, 0);
            List<String[]> rows = new ArrayList<>();
            for (TopologyDevice dev: sub.devices()) {
                String identity = "Nombre: " + Text.dash(dev.name()) + "\nNombre anunciado: " + Text.dash(dev.hostname())
                        + "\nTipo: " + Text.dash(dev.kindLabel()) + " · Fabricante: " + Text.dash(dev.vendor())
                        + "\nRouter: " + yesNo(dev.router()) + " · Respuesta reciente: " + yesNo(dev.online());
                String addresses = "IPv4: " + Text.dash(dev.ip()) + "\nMAC: " + Text.dash(dev.mac())
                        + "\nIPv6 pública: " + Text.dash(dev.v6()) + "\nIPv6 local: " + Text.dash(dev.v6Local());
                String evidence = "—";
                if (dev.evidence() != null) {
                    evidence = Text.dash(dev.evidence().label()) + "\nFuente IPv6: "
                            + dev.evidence().ipv6Source().name() + "\nADB conecta/empareja/heredado: "
                            + yesNo(dev.evidence().adbConnect()) + "/" + yesNo(dev.evidence().adbPairing()) + "/"
                            + yesNo(dev.evidence().adbLegacy()) + "\nModelo: " + Text.dash(dev.evidence().model())
                            + " · Nombre: " + Text.dash(dev.evidence().announcedName())
                            + " · Ausencias ADB: " + dev.evidence().adbMisses();
                    var services = dev.evidence().services();
                    if (!services.model().isBlank()) identity += "\nModelo: " + services.model();
                    if (!services.source().isBlank()) evidence += "\nServicios: " + services.source();
                    if (!services.portals().isEmpty()) evidence += "\nPortales: " + String.join(" · ", services.portals());
                }
                rows.add(new String[]{identity, addresses, evidence});
            }
            d.table(new String[]{"Identidad", "Direcciones", "Evidencia"},
                    new double[]{0.36, 0.29, 0.35}, rows, "Sin dispositivos · " + EMPTY);
        }
    }

    // ===================== ESCANEO DE PUERTOS Y AJUSTES =====================

    private static void portScan(Doc d, PortScan s) {
        d.heading1("Último escaneo de puertos");
        measured(d, s.at());
        d.field("Destino", Text.dash(s.address()), INK);
        d.field("Rango TCP", s.firstPort() + "–" + s.lastPort(), INK);
        d.field("Progreso", "Iniciados: " + s.started() + " · Probados: " + s.tested()
                + " · Cancelado: " + yesNo(s.cancelled()), INK);
        d.field("Resultados", "Abiertos: " + s.open() + " · Cerrados: " + s.closed()
                + " · Errores: " + s.errors(), INK);
        d.field("Puertos abiertos", intList(s.openPorts()), s.openPorts().isEmpty() ? MUTED : ACCENT);
    }

    private static void settings(Doc d, EffectiveSettings s) {
        d.heading1("Ajustes efectivos");
        d.field("Foto tomada", stamp(d, s.at()), MUTED);
        for (SettingGroup group: s.groups()) {
            d.heading2(Text.dash(group.name()));
            List<String[]> rows = new ArrayList<>();
            for (SettingValue value: group.values()) {
                String measured = Text.dash(value.value());
                if (value.unit() != null && !value.unit().isBlank()) measured += " " + value.unit();
                rows.add(new String[]{Text.dash(value.label()), measured, Text.dash(value.key())});
            }
            d.table(new String[]{"Ajuste", "Valor efectivo", "Clave"}, new double[]{0.45, 0.25, 0.30}, rows,
                    "Sin ajustes · " + EMPTY);
        }
    }

    // ===================== REGISTRO DE EVENTOS =====================

    private static void events(Doc d, EventHistory s) {
        d.heading1("Registro de eventos");
        measured(d, s.at());
        List<String[]> rows = new ArrayList<>();
        for (EventEntry event: s.entries()) {
            String dates = "Inicio: " + stamp(d, event.at()) + "\nActualizado: " + stamp(d, event.updatedAt());
            String state = levelCode(event.state()) + "\nActivo: " + yesNo(event.active());
            String incident = "Incidente relacionado: " + (event.incidentId() > 0 ? "#" + event.incidentId() : "—")
                    + "\nDuración: " + event.durationMs() + " ms\nSíntomas: " + event.symptoms();
            String detail = Text.dash(event.title()) + "\n" + Text.dash(event.detail());
            rows.add(new String[]{"#" + event.id(), dates, state, incident, detail});
        }
        d.table(new String[]{"ID", "Inicio / actualización", "Estado", "Correlación", "Título y detalle"},
                new double[]{0.07, 0.23, 0.15, 0.22, 0.33}, rows, "Sin eventos registrados · " + EMPTY);
    }

    // ===================== REGISTRO TECNICO =====================

    private static void log(Doc d, LogExcerpt s) {
        d.heading1("Registro técnico");
        measured(d, s.at());
        d.para("Cola del registro activo: " + Text.dash(s.path()) + " · " + s.includedBytes() + " de " + s.totalBytes()
                + " bytes" + (s.truncated() ? " (truncado)" : ""), F1, TBL, MUTED, 0);
        String[] lines = s.text() == null ? new String[0] : s.text().split("\n", -1);
        d.space(2);
        for (String line: lines) {
            String ln = line.replace("\r", "");
            d.para(ln, F3, LOG, INK, 0);
        }
    }

    // ===================== HELPERS DE VEREDICTO/TEXTO =====================

    // COLOR DE UN ESTADO DE PILDORA; LOS NOMBRES DE ENUM DE DOMINIO QUEDAN EN TINTA (EL TEXTO LLEVA EL VEREDICTO)
    static double[] stateColor(String st) {
        if (st == null) return INK;
        return switch (st) {
            case "GOOD" -> GREEN;
            case "BAD", "DANGER" -> RED;
            case "AMBER", "WARNING" -> AMBER;
            case "NEUTRAL", "UNKNOWN" -> MUTED;
            default -> INK;
        };
    }

    private static String levelWord(String level) {
        if (level == null) return "inconcluso";
        return switch (level) {
            case "GOOD" -> "normal";
            case "AMBER", "WARNING" -> "advertencia";
            case "BAD", "DANGER" -> "problema";
            default -> "inconcluso";
        };
    }

    private static String probeWord(String probe) {
        if (probe == null) return "sin sondear";
        return switch (probe) {
            case "SUPPORTED" -> "compatible";
            case "REFUSED" -> "rechazado";
            case "UNSUPPORTED" -> "no compatible";
            case "TIMEOUT" -> "sin respuesta";
            default -> "sin sondear";
        };
    }

    private static String categoryWord(String category) {
        if (category == null) return "—";
        return switch (category) {
            case "ETHERNET" -> "Ethernet";
            case "WIFI" -> "Wi-Fi";
            case "BLUETOOTH" -> "Bluetooth";
            case "TUNNEL" -> "Túnel";
            case "LOOPBACK" -> "Bucle local";
            default -> "Otro";
        };
    }

    private static String bitRate(long bps) {
        return Text.rateLine(Math.max(0, bps) / 1_000_000.0);
    }

    private static double[] deepColor(String st) {
        if (st == null) return INK;
        return switch (st) {
            case "OK" -> GREEN;
            case "REQUIRES_ELEVATION" -> AMBER;
            case "FAILED" -> RED;
            default -> MUTED;
        };
    }

    private static String stateWord(String st) {
        if (st == null) return "—";
        return switch (st) {
            case "GOOD" -> "conectado";
            case "BAD" -> "desconectado";
            default -> "desconocido";
        };
    }

    private static void measured(Doc d, long at) {
        d.field("Medido", stamp(d, at), MUTED);
    }

    private static String stamp(Doc d, long at) {
        return at > 0 ? d.human(at) + " · epoch " + at + " ms" : "sin sello de tiempo";
    }

    private static String levelCode(String level) {
        return levelWord(level) + " [" + Text.dash(level) + "]";
    }

    private static String yesNo(boolean value) {
        return value ? "sí" : "no";
    }

    private static String rate(long bps) {
        return bps >= 0 ? Text.rateLine(bps / 1_000_000.0) : "—";
    }

    private static String number(Double value) {
        return value != null ? fmt(value) : "—";
    }

    private static String list(List<String> values) {
        return values == null || values.isEmpty() ? "—" : String.join(", ", values);
    }

    private static String intList(List<Integer> values) {
        if (values == null || values.isEmpty()) return "—";
        List<String> text = new ArrayList<>(values.size());
        for (int value: values) text.add(Integer.toString(value));
        return String.join(", ", text);
    }

    private static String join(String a, String b, String sep) {
        boolean ba = a == null || a.isBlank(), bb = b == null || b.isBlank();
        if (ba && bb) return "—";
        if (ba) return b;
        if (bb) return a;
        return a + sep + b;
    }

    static double leading(double size) {
        return size * 1.4;
    }

    // ===================== FORMATO DE NUMERO PDF (PUNTO FIJO, SIN LOCALE) =====================

    static String fmt(double v) {
        long scaled = Math.round(v * 100.0);
        long ip = scaled / 100;
        long fp = Math.abs(scaled % 100);
        if (fp == 0) return Long.toString(ip);
        String f = fp < 10 ? "0" + fp : Long.toString(fp);
        if (f.charAt(1) == '0') f = f.substring(0, 1);
        return ip + "." + f;
    }

    // ===================== MOTOR DE MAQUETA Y ENSAMBLADO PDF =====================

    // ACUMULADOR DE PAGINAS: CADA PAGINA ES UN FLUJO DE OPERADORES (CARACTERES 0-255) QUE SE CODIFICA ISO-8859-1
    private static final class Doc {
        final boolean compress;
        final List<StringBuilder> pages = new ArrayList<>();
        StringBuilder cur;
        double y;

        Doc(boolean compress) {
            this.compress = compress;
            newPage();
        }

        void newPage() {
            cur = new StringBuilder(4096);
            pages.add(cur);
            y = PAGE_H - MARGIN;
        }

        String human(long at) {
            return Text.human(at);
        }

        // BAJA EL CURSOR SIN DIBUJAR (HUECOS PEQUEÑOS); LOS DIBUJOS REALES SE PROTEGEN CON ensure
        void space(double h) {
            y -= h;
        }

        // SALTO DE PAGINA SI LA LINEA QUE VIENE NO CABE POR ENCIMA DEL PIE
        void ensure(double need) {
            if (y - need < BOTTOM) newPage();
        }

        void put(double x, double yy, String font, double size, double[] col, String s) {
            writeText(cur, x, yy, font, size, col, s);
        }

        void rule(double x1, double y1, double x2, double y2) {
            cur.append(fmt(RULE[0])).append(' ').append(fmt(RULE[1])).append(' ').append(fmt(RULE[2]))
                    .append(" RG 0.6 w ").append(fmt(x1)).append(' ').append(fmt(y1)).append(" m ")
                    .append(fmt(x2)).append(' ').append(fmt(y2)).append(" l S\n");
        }

        void heading1(String t) {
            space(12);
            double lead = leading(H1);
            // RESERVA TAMBIÉN EL PRIMER BLOQUE PARA QUE EL TÍTULO NO QUEDE HUÉRFANO JUNTO AL PIE.
            ensure(lead + 72);
            y -= lead * 0.8;
            put(MARGIN, y, F2, H1, ACCENT, t);
            double ry = y - 5;
            rule(MARGIN, ry, PAGE_W - MARGIN, ry);
            y = ry - 10;
        }

        void heading2(String t) {
            space(9);
            double lead = leading(H2);
            ensure(lead + 72);
            y -= lead * 0.8;
            put(MARGIN, y, F2, H2, INK, t);
            // EL SIGUIENTE RENGLON PARTE DESPUES DE UN LEADING COMPLETO; OCHO PUNTOS PISABAN LOS DESCENDENTES.
            y -= lead;
        }

        void para(String s, String font, double size, double[] color, double indent) {
            double lead = leading(size);
            double avail = PAGE_W - MARGIN - (MARGIN + indent);
            for (String ln: wrap(s, font, size, avail)) {
                ensure(lead);
                put(MARGIN + indent, y, font, size, color, ln);
                y -= lead;
            }
        }

        void bullet(String s) {
            para("• " + s, F1, BODY, INK, INDENT);
        }

        // ETIQUETA EN NEGRITA + VALOR COLOREADO CON SANGRIA COLGANTE; SI LA ETIQUETA ES MUY LARGA, VALOR APARTE
        void field(String label, String value, double[] valColor) {
            String v = value == null || value.isBlank() ? "—" : value;
            double lead = leading(BODY);
            String lab = label + ":";
            double lw = textWidth(lab, F2, BODY);
            double x2 = MARGIN + lw + FIELD_GAP;
            double avail = PAGE_W - MARGIN - x2;
            if (avail < 90) {
                ensure(lead);
                put(MARGIN, y, F2, BODY, MUTED, lab);
                y -= lead;
                para(v, F1, BODY, valColor, INDENT);
                y -= FIELD_BOTTOM;
                return;
            }
            List<String> lines = wrap(v, F1, BODY, avail);
            for (int i = 0; i < lines.size(); i++) {
                ensure(lead);
                if (i == 0) put(MARGIN, y, F2, BODY, MUTED, lab);
                put(x2, y, F1, BODY, valColor, lines.get(i));
                y -= lead;
            }
            y -= FIELD_BOTTOM;
        }

        // TABLA CON AJUSTE POR CELDA Y CABECERA REPETIDA EN CADA SALTO DE PAGINA; LISTA VACIA -> NOTA
        void table(String[] headers, double[] fr, List<String[]> rows, String emptyNote) {
            double lead = leading(TBL);
            double padX = 5, padY = 4;
            double[] colX = new double[headers.length];
            double[] colW = new double[headers.length];
            double cx = MARGIN;
            for (int i = 0; i < headers.length; i++) {
                colX[i] = cx;
                colW[i] = fr[i] * CONTENT_W;
                cx += colW[i];
            }
            tableHeader(headers, colX, colW, lead, padX, padY, lead + 2 * padY);
            if (rows.isEmpty()) {
                space(padY);
                if (emptyNote != null && !emptyNote.isEmpty()) para(emptyNote, F1, TBL, MUTED, 0);
                return;
            }
            for (String[] row: rows) {
                List<List<String>> cells = new ArrayList<>();
                int maxLines = 1;
                for (int i = 0; i < headers.length; i++) {
                    String txt = i < row.length && row[i] != null ? row[i] : "";
                    List<String> wl = wrap(txt, F1, TBL, colW[i] - 2 * padX);
                    cells.add(wl);
                    maxLines = Math.max(maxLines, wl.size());
                }
                int from = 0;
                while (from < maxLines) {
                    int fits = (int) Math.floor((y - BOTTOM - 2 * padY - 2) / lead);
                    if (fits < 1) {
                        newPage();
                        tableHeader(headers, colX, colW, lead, padX, padY, lead + 2 * padY);
                        continue;
                    }
                    int count = Math.min(maxLines - from, fits);
                    double rowH = count * lead + 2 * padY;
                    double top = y - padY;
                    for (int i = 0; i < headers.length; i++) {
                        double yy = top;
                        List<String> cell = cells.get(i);
                        for (int line = from; line < Math.min(cell.size(), from + count); line++) {
                            put(colX[i] + padX, yy, F1, TBL, INK, cell.get(line));
                            yy -= lead;
                        }
                    }
                    y -= rowH;
                    rule(MARGIN, y + padY, PAGE_W - MARGIN, y + padY);
                    y -= 2;
                    from += count;
                    if (from < maxLines) {
                        newPage();
                        tableHeader(headers, colX, colW, lead, padX, padY, lead + 2 * padY);
                    }
                }
            }
        }

        private void tableHeader(String[] headers, double[] colX, double[] colW, double lead, double padX,
                                 double padY, double afterNeed) {
            List<List<String>> lines = new ArrayList<>(headers.length);
            int maxLines = 1;
            for (int i = 0; i < headers.length; i++) {
                List<String> wrapped = wrap(headers[i], F2, TBL, colW[i] - 2 * padX);
                lines.add(wrapped);
                maxLines = Math.max(maxLines, wrapped.size());
            }
            double height = maxLines * lead + 2 * padY;
            ensure(height + afterNeed);
            double top = y - padY;
            for (int i = 0; i < headers.length; i++) {
                double yy = top;
                for (String ln: lines.get(i)) {
                    put(colX[i] + padX, yy, F2, TBL, MUTED, ln);
                    yy -= lead;
                }
            }
            y -= height;
            double ry = y + padY;
            rule(MARGIN, ry, PAGE_W - MARGIN, ry);
            y -= 2;
        }

        // ENSAMBLA EL PDF 1.4: CABECERA, OBJETOS NUMERADOS, ARBOL DE PAGINAS, FUENTES, XREF Y TRAILER
        byte[] build() {
            footers();
            StringBuilder pdf = new StringBuilder(1 << 16);
            pdf.append("%PDF-1.4\n");
            // COMENTARIO BINARIO: MARCA EL FICHERO COMO NO-ASCII PARA LAS HERRAMIENTAS QUE TRANSFIEREN EN MODO TEXTO
            pdf.append('%').append((char) 0xE2).append((char) 0xE3).append((char) 0xCF).append((char) 0xD3).append('\n');

            int nObjs = 5 + 2 * pages.size();
            int[] off = new int[nObjs + 1];

            off[1] = pdf.length();
            pdf.append("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

            off[2] = pdf.length();
            StringBuilder kids = new StringBuilder();
            for (int i = 0; i < pages.size(); i++) {
                if (i > 0) kids.append(' ');
                kids.append(6 + 2 * i).append(" 0 R");
            }
            pdf.append("2 0 obj\n<< /Type /Pages /Kids [").append(kids).append("] /Count ")
                    .append(pages.size()).append(" >>\nendobj\n");

            off[3] = pdf.length();
            pdf.append("3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n");
            off[4] = pdf.length();
            pdf.append("4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n");
            off[5] = pdf.length();
            pdf.append("5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n");

            for (int i = 0; i < pages.size(); i++) {
                int pn = 6 + 2 * i, cn = pn + 1;
                byte[] raw = pages.get(i).toString().getBytes(StandardCharsets.ISO_8859_1);
                byte[] stream = compress ? deflate(raw) : raw;
                String filter = compress ? " /Filter /FlateDecode" : "";

                off[pn] = pdf.length();
                pdf.append(pn).append(" 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ")
                        .append(fmt(PAGE_W)).append(' ').append(fmt(PAGE_H))
                        .append("] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ")
                        .append(cn).append(" 0 R >>\nendobj\n");

                off[cn] = pdf.length();
                pdf.append(cn).append(" 0 obj\n<< /Length ").append(stream.length).append(filter)
                        .append(" >>\nstream\n");
                for (byte b: stream) pdf.append((char) (b & 0xFF));
                pdf.append("\nendstream\nendobj\n");
            }

            int xref = pdf.length();
            pdf.append("xref\n0 ").append(nObjs + 1).append('\n');
            pdf.append("0000000000 65535 f \n");
            for (int i = 1; i <= nObjs; i++) pdf.append(String.format("%010d 00000 n \n", off[i]));
            pdf.append("trailer\n<< /Size ").append(nObjs + 1).append(" /Root 1 0 R >>\nstartxref\n")
                    .append(xref).append("\n%%EOF\n");

            return pdf.toString().getBytes(StandardCharsets.ISO_8859_1);
        }

        // PIE "página N de M" CENTRADO: SE AÑADE AL FINAL, CUANDO YA SE CONOCE EL TOTAL DE PAGINAS
        private void footers() {
            int m = pages.size();
            for (int i = 0; i < m; i++) {
                String f = "Nexus Diagnosis · página " + (i + 1) + " de " + m;
                double w = textWidth(f, F1, FOOT);
                writeText(pages.get(i), (PAGE_W - w) / 2, FOOTER_Y, F1, FOOT, MUTED, f);
            }
        }

        private static byte[] deflate(byte[] raw) {
            Deflater def = new Deflater(Deflater.DEFAULT_COMPRESSION);
            def.setInput(raw);
            def.finish();
            ByteArrayOutputStream bo = new ByteArrayOutputStream(Math.max(64, raw.length / 2));
            byte[] buf = new byte[4096];
            while (!def.finished()) bo.write(buf, 0, def.deflate(buf));
            def.end();
            return bo.toByteArray();
        }
    }

    // ===================== PRIMITIVAS DE TEXTO Y WinAnsi =====================

    // UNA LINEA DE TEXTO POSICIONADA EN ABSOLUTO (Tm): SIMPLIFICA LOS SALTOS DE PAGINA Y EVITA LLEVAR CURSOR EN PDF
    static void writeText(StringBuilder b, double x, double y, String font, double size, double[] col, String s) {
        b.append("BT /").append(font).append(' ').append(fmt(size)).append(" Tf ")
                .append(fmt(col[0])).append(' ').append(fmt(col[1])).append(' ').append(fmt(col[2])).append(" rg ")
                .append("1 0 0 1 ").append(fmt(x)).append(' ').append(fmt(y)).append(" Tm (");
        for (int by: toWinAnsi(s)) {
            if (by == '(' || by == ')' || by == '\\') b.append('\\');
            b.append((char) by);
        }
        b.append(") Tj ET\n");
    }

    static double textWidth(String s, String font, double size) {
        boolean mono = F3.equals(font);
        int sum = 0;
        for (int b: toWinAnsi(s)) sum += mono ? 600 : W[b];
        double width = sum / 1000.0 * size;
        return F2.equals(font) ? width * 1.04 : width;
    }

    // AJUSTE DE LINEA A UN ANCHO: RESPETA SALTOS DUROS Y PARTE PALABRAS LARGAS POR CARACTERES.
    static List<String> wrap(String s, String font, double size, double maxW) {
        List<String> out = new ArrayList<>();
        if (s == null || s.isEmpty()) {
            out.add("");
            return out;
        }
        double cap = maxW < 24 ? 24 : maxW;
        String normalized = s.replace("\r\n", "\n").replace('\r', '\n');
        for (String hardLine: normalized.split("\n", -1)) {
            if (hardLine.isEmpty()) {
                out.add("");
                continue;
            }
            StringBuilder line = new StringBuilder();
            for (String word: hardLine.split(" ", -1)) {
                if (textWidth(word, font, size) > cap) {
                    if (line.length() > 0) {
                        out.add(line.toString());
                        line.setLength(0);
                    }
                    StringBuilder chunk = new StringBuilder();
                    for (int i = 0; i < word.length(); i++) {
                        chunk.append(word.charAt(i));
                        if (chunk.length() > 1 && textWidth(chunk.toString(), font, size) > cap) {
                            chunk.setLength(chunk.length() - 1);
                            out.add(chunk.toString());
                            chunk = new StringBuilder().append(word.charAt(i));
                        }
                    }
                    line.append(chunk);
                    continue;
                }
                String cand = line.length() == 0 ? word : line + " " + word;
                if (textWidth(cand, font, size) <= cap) {
                    line.setLength(0);
                    line.append(cand);
                } else {
                    out.add(line.toString());
                    line.setLength(0);
                    line.append(word);
                }
            }
            out.add(line.toString());
        }
        return out;
    }

    // EXPANDE LAS TRANSLITERACIONES CON SENTIDO (FLECHAS, >=, <=) Y MAPEA CADA CARACTER A UN BYTE WinAnsi
    static int[] toWinAnsi(String s) {
        StringBuilder t = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '→' -> t.append("->");
                case '←' -> t.append("<-");
                case '↑' -> t.append('^');
                case '↓' -> t.append('v');
                case '≥' -> t.append(">=");
                case '≤' -> t.append("<=");
                default -> t.append(c);
            }
        }
        int[] out = new int[t.length()];
        for (int i = 0; i < t.length(); i++) out[i] = winAnsiByte(t.charAt(i));
        return out;
    }

    // CARACTER -> BYTE WinAnsi (CP1252). Latin-1 0xA0-0xFF COINCIDE; EL TRAMO 0x80-0x9F LLEVA TABLA; RESTO -> '?'
    static int winAnsiByte(char c) {
        if (c < 0x20 || c == 0x7F) return 0x20;
        if (c <= 0x7E) return c;
        if (c >= 0xA0 && c <= 0xFF) return c;
        return switch (c) {
            case '€' -> 0x80;
            case '‚' -> 0x82;
            case 'ƒ' -> 0x83;
            case '„' -> 0x84;
            case '…' -> 0x85;
            case '†' -> 0x86;
            case '‡' -> 0x87;
            case 'ˆ' -> 0x88;
            case '‰' -> 0x89;
            case 'Š' -> 0x8A;
            case '‹' -> 0x8B;
            case 'Œ' -> 0x8C;
            case 'Ž' -> 0x8E;
            case '‘' -> 0x91;
            case '’' -> 0x92;
            case '“' -> 0x93;
            case '”' -> 0x94;
            case '•' -> 0x95;
            case '–' -> 0x96;
            case '—' -> 0x97;
            case '˜' -> 0x98;
            case '™' -> 0x99;
            case 'š' -> 0x9A;
            case '›' -> 0x9B;
            case 'œ' -> 0x9C;
            case 'ž' -> 0x9E;
            case 'Ÿ' -> 0x9F;
            default -> 0x3F;
        };
    }
}
