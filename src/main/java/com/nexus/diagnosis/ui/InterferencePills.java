package com.nexus.diagnosis.ui;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

import com.nexus.diagnosis.net.DeepDiagnosis;
import com.nexus.diagnosis.net.Etw;
import com.nexus.diagnosis.net.NetServices;
import com.nexus.diagnosis.net.ProxyConfig;
import com.nexus.diagnosis.net.RootStore;
import com.nexus.diagnosis.net.TlsInspect;
import com.nexus.diagnosis.net.Wfp;
import com.nexus.diagnosis.ui.DnsPills.State;

/**
 * Mapeo puro (sin JavaFX) de los veredictos de interferencia a estados de pildora y texto en español.
 * Reune la logica de la seccion "Interferencia" (TLS, raices, proxy, servicios, ETW, diagnostico profundo)
 * fuera de la GUI para poder probarla sin arrancar el toolkit; DashboardView solo pinta lo que devuelve.
 */
public final class InterferencePills {
    private InterferencePills() {}

    private static final DateTimeFormatter HM = DateTimeFormatter.ofPattern("HH:mm");

    // ===================== TLS (§5) =====================

    // SOLO INTERCEPTED Y UNTRUSTED_INTERCEPTOR SON ACUSACIONES (ALARMA); ANCHOR_GAP = INCONCLUSIVO
    public static State tlsState(TlsInspect.State s) {
        if (s == null) return State.NEUTRAL;
        return switch (s) {
            case CLEAN -> State.GOOD;
            case ANCHOR_GAP -> State.AMBER;
            case DISTRUSTED_BY_WINDOWS -> State.NEUTRAL;
            case INTERCEPTED, UNTRUSTED_INTERCEPTOR -> State.BAD;
            case UNREACHABLE -> State.NEUTRAL;
        };
    }

    public static String tlsText(TlsInspect.State s) {
        if (s == null) return "Sin medir";
        return switch (s) {
            case CLEAN -> "Sin interceptación TLS";
            case ANCHOR_GAP -> "Inconclusivo — desfase de generación cacerts";
            case DISTRUSTED_BY_WINDOWS -> "Nota: ancla confiada por cacerts, rechazada por Windows";
            case INTERCEPTED -> "Interceptación TLS detectada";
            case UNTRUSTED_INTERCEPTOR -> "Interceptor no confiable — cadena rechazada por ambas tiendas";
            case UNREACHABLE -> "Sin alcance — no se pudo medir";
        };
    }

    // SEVERIDAD DEL VEREDICTO TLS COMO ACUSACION: SOLO LAS VERDADERAS ALARMAS SON "alarm"
    public static String tlsSeverityLabel(TlsInspect.State s) {
        if (s == null) return "neutral";
        return switch (s) {
            case CLEAN -> "neutral";
            case ANCHOR_GAP -> "caution";
            case DISTRUSTED_BY_WINDOWS -> "neutral";
            case INTERCEPTED, UNTRUSTED_INTERCEPTOR -> "alarm";
            case UNREACHABLE -> "neutral";
        };
    }

    // TEXTO POR FILA DE CADENA TLS (ANCLA + ESTADO + DETALLE)
    static State chainState(TlsInspect.Chain c) {
        return tlsState(c.state());
    }

    public static String chainStateText(TlsInspect.Chain c) {
        return tlsText(c.state());
    }

    // ===================== ROOT STORE (§5) =====================

    // BUCKET "FUERA DEL BASELINE": NEUTRAL SIEMPRE (RAICES LEGACY DE WINDOWS, NO ES ALARMA)
    static State baselineDiffState() {
        return State.NEUTRAL;
    }

    // BUCKET "SOSPECHOSO": ALARMA (ROJO) SI HAY >=1
    static State suspiciousState(int count) {
        return count > 0 ? State.BAD : State.GOOD;
    }

    // BUCKET "INSTALADO POR EL USUARIO": ALARMA SI HAY >=1 (SENAL FUERTE DE INTERCEPTACION LOCAL)
    static State userInstalledState(int count) {
        return count > 0 ? State.BAD : State.GOOD;
    }

    // BUCKET "CADUCADO": NEUTRAL SIEMPRE (RAICES LEGACY CADUCADAS SON NORMALES EN WINDOWS)
    static State expiredState(List<RootStore.RootCert> suspicious) {
        // SOLO ES ALARMA SI ALGUNA CADUCADA TAMBIEN ES SOSPECHOSA
        for (RootStore.RootCert s: suspicious) if (s.expired()) return State.BAD;
        return State.NEUTRAL;
    }

    // RESUMEN DEL ALMACEN DE RAICES: PEOR DE SOSPECHOSO Y USER-INSTALLED
    public static State rootsOverall(RootStore.Audit a) {
        if (a == null) return State.NEUTRAL;
        if (!a.suspicious().isEmpty() || !a.userInstalled().isEmpty()) return State.BAD;
        return State.GOOD;
    }

    public static String rootsText(RootStore.Audit a) {
        if (a == null) return "Sin auditoría";
        if (!a.userInstalled().isEmpty()) return a.userInstalled().size() + " raíz(ces) instalada(s) por el usuario";
        if (!a.suspicious().isEmpty()) return a.suspicious().size() + " raíz(ces) sospechosa(s)";
        return "Almacén limpio";
    }

    // ===================== PROXY / PAC / WPAD (§5.8) =====================

    // autoDetect=true CON wpadResolves=false = POR DEFECTO DE WINDOWS (NEUTRAL)
    // autoDetect=true CON wpadResolves=true = ALGO CONTESTA WPAD (CAUCION)
    // PROXY ACTIVO = INFORMACIONAL (NEUTRAL), NO UNA ALARMA POR SI SOLO
    public static State proxyState(ProxyConfig.ProxyState ps) {
        if (ps == null) return State.NEUTRAL;
        if (ps.wpadResolves()) return State.AMBER;
        for (ProxyConfig.Proxy p: ps.configs()) if (p.enabled()) return State.NEUTRAL;
        return State.GOOD;
    }

    public static String proxyText(ProxyConfig.ProxyState ps) {
        if (ps == null) return "Sin datos de proxy";
        List<String> parts = new ArrayList<>();
        boolean anyProxy = false;
        boolean anyAutoDetect = false;
        for (ProxyConfig.Proxy p: ps.configs()) {
            if (p.enabled()) {
                anyProxy = true;
                parts.add(p.source() + ": " + p.server());
            }
            if (p.autoDetect()) anyAutoDetect = true;
        }
        if (ps.wpadResolves()) return "WPAD activo — algo contesta wpad en esta red";
        if (anyProxy) return "Proxy activo: " + String.join(", ", parts);
        if (anyAutoDetect) return "WPAD activo — valor por defecto de Windows; sin respuesta WPAD en esta red";
        return "Sin proxy configurado";
    }

    // WPAD AUTO-DETECT: ESTADO PARA LA LINEA INFORMACIONAL
    public static State wpadState(ProxyConfig.ProxyState ps) {
        if (ps == null) return State.NEUTRAL;
        if (ps.wpadResolves()) return State.AMBER;
        return State.NEUTRAL;
    }

    public static String wpadText(ProxyConfig.ProxyState ps) {
        if (ps == null) return "Sin datos";
        boolean autoDetect = false;
        for (ProxyConfig.Proxy p: ps.configs()) if (p.autoDetect()) autoDetect = true;
        if (!autoDetect) return "WPAD desactivado";
        if (ps.wpadResolves()) return "WPAD activo — algo contesta wpad en esta red (¿quién?)";
        return "WPAD activo — valor por defecto de Windows; sin respuesta WPAD en esta red";
    }

    // ===================== SERVICIOS DE RED (§10) =====================

    // BFE DETENIDO = CRITICO (RED ROTA); OTRO AUTO DETENIDO = CAUCION; TODO BIEN = VERDE
    public static State serviceOverallState(List<NetServices.Service> services, boolean wifiPresent) {
        if (services == null || services.isEmpty()) return State.NEUTRAL;
        List<NetServices.Service> down = NetServices.stoppedButShouldRun(services, wifiPresent);
        if (down.isEmpty()) return State.GOOD;
        for (NetServices.Service s: down) if ("BFE".equals(s.name())) return State.BAD;
        return State.AMBER;
    }

    public static String serviceOverallText(List<NetServices.Service> services, boolean wifiPresent) {
        if (services == null || services.isEmpty()) return "Sin datos de servicios";
        List<NetServices.Service> down = NetServices.stoppedButShouldRun(services, wifiPresent);
        if (down.isEmpty()) return "Todos los servicios vigilados están en ejecución";
        List<String> names = new ArrayList<>();
        for (NetServices.Service s: down) names.add(s.name());
        return "Detenido(s): " + String.join(", ", names);
    }

    // ESTADO DE UN SERVICIO INDIVIDUAL: CORRIENDO = VERDE; DETENIDO+AUTO = ROJO; DETENIDO+MANUAL = NEUTRO
    public static State serviceState(NetServices.Service s) {
        if (s.running()) return State.GOOD;
        if (s.stopped() && s.automatic()) return State.BAD;
        if (s.stopped()) return State.NEUTRAL;
        return State.AMBER;
    }

    public static String serviceStateText(NetServices.Service s) {
        return s.stateText() + " (" + s.startTypeText() + ")";
    }

    // ===================== ETW (§11) =====================

    // ETW NO DISPONIBLE = ESPERADO PARA UN USUARIO ESTANDAR: INFORMACIONAL, NUNCA CAUCION
    // CAPACIDAD EFECTIVA: UNA MUESTRA DEL HELPER YA INICIADA DEMUESTRA EL SEGUIMIENTO AUNQUE LA GUI SIGA SIN ELEVAR
    public static State etwState(Etw.EtwCapability cap, Etw.Sample proven) {
        if (proven != null && proven.started()) return State.GOOD;
        if (cap == null) return State.NEUTRAL;
        return cap.available() ? State.GOOD : State.NEUTRAL;
    }

    public static String etwText(Etw.EtwCapability cap, Etw.Sample proven) {
        if (proven != null && proven.started()) return "Seguimiento profundo disponible (vía helper elevado)";
        if (cap == null) return "Sin datos de capacidad ETW";
        if (cap.available()) return "Seguimiento profundo disponible";
        return "Seguimiento profundo requiere elevación";
    }

    // ===================== DIAGNOSTICO PROFUNDO (§13) =====================

    public static State deepState(DeepDiagnosis.DeepResult r) {
        if (r == null) return State.NEUTRAL;
        return switch (r.state()) {
            case OK -> State.GOOD;
            case REQUIRES_ELEVATION -> State.AMBER;
            case DECLINED -> State.NEUTRAL;
            case UNAVAILABLE_IN_DEV -> State.NEUTRAL;
            case FAILED -> State.BAD;
        };
    }

    public static String deepText(DeepDiagnosis.DeepResult r) {
        if (r == null) return "Sin ejecutar";
        return switch (r.state()) {
            case OK -> "Motor WFP abierto · código " + r.wfpCode();
            case REQUIRES_ELEVATION -> "Motor WFP no abierto · código " + r.wfpCode() + " (requiere elevación)";
            case DECLINED -> "No ejecutado (consentimiento cancelado)";
            case UNAVAILABLE_IN_DEV -> "No disponible en modo desarrollo";
            case FAILED -> "Falló el diagnóstico profundo";
        };
    }

    // FILTROS WFP: RESUMEN INFORMACIONAL DE LA CAPA DE FILTRADO (¿QUIEN BLOQUEA?); VERDE = SE LEYERON TODAS LAS CAPAS
    public static State filtersState(Wfp.FilterSummary f) {
        if (f == null || !f.opened()) return State.NEUTRAL;
        // CUALQUIER CAPA ALE DENEGADA (code!=0) ES LECTURA PARCIAL: AMBAR, NUNCA UN "SIN FILTROS" LIMPIO EN VERDE
        if (f.code() != 0) return State.AMBER;
        return f.total() > 0 ? State.GOOD : State.NEUTRAL;
    }

    public static String filtersText(Wfp.FilterSummary f) {
        if (f == null) return "Sin resumen de filtros";
        if (!f.opened()) return "Motor WFP no abierto · código " + f.code() + " (requiere elevación)";
        if (f.total() == 0 && f.code() != 0) return "Filtros ALE no legibles · código " + f.code() + " (requiere elevación)";
        if (f.total() == 0) return "Sin filtros en las capas ALE de autorización";
        StringBuilder b = new StringBuilder();
        b.append(f.blocking()).append(" BLOCK de ").append(f.total()).append(" filtros ALE");
        if (f.code() != 0) b.append(" · lectura parcial, código ").append(f.code());
        if (f.capped()) b.append(" (tope alcanzado)");
        if (!f.providers().isEmpty()) {
            List<String> parts = new ArrayList<>();
            for (Wfp.ProviderBlock p: f.providers()) parts.add(p.name() + " (" + p.blocking() + ")");
            b.append(" · ").append(String.join(", ", parts));
            // LOS NOMBRES VIAJAN ACOTADOS: EL RESTO SE CUENTA EN VEZ DE DESAPARECER SIN AVISO
            int hidden = f.providerTotal() - f.providers().size();
            if (hidden > 0) b.append(" y ").append(hidden).append(" más");
        }
        return b.toString();
    }

    // MUESTRA ETW: SESION DE TRAZA ACOTADA DEL HELPER ELEVADO; VERDE = ARRANCO, NEUTRAL = REQUIERE ELEVACION
    public static State etwSampleState(Etw.Sample s) {
        if (s == null) return State.NEUTRAL;
        return s.started() ? State.GOOD : State.NEUTRAL;
    }

    public static String etwSampleText(Etw.Sample s) {
        if (s == null) return "Sin muestra ETW";
        if (!s.started()) return "Sesión ETW no iniciada · código " + s.code() + " (requiere elevación)";
        String prov = s.providerEnabled() ? "proveedor TCPIP activo" : "proveedor no enlazado";
        return "Sesión ETW " + s.elapsedMs() + " ms · " + prov + " · " + s.buffersWritten()
                + " buffers, " + s.eventsLost() + " eventos perdidos";
    }

    // ===================== EVENTOS ETW (§11, FASE 2) =====================

    // UMBRALES HEURISTICOS SOBRE LA VENTANA DE ~3s (Etw.EVENTS_MS): UN RST/REINTENTO SUELTO ES NORMAL, NUNCA ALARMA.
    // AMBAR = ENLACE QUE SUFRE; ROJO = ENLACE CLARAMENTE ENFERMO. EL RST SALIENTE ES MENOS DIAGNOSTICO: SOLO AMBAR
    private static final long RETRANS_AMBER = 10, RETRANS_BAD = 40;
    private static final long RST_IN_AMBER = 5, RST_IN_BAD = 20;
    private static final long RST_OUT_AMBER = 10;
    private static final long CONNFAIL_AMBER = 2, CONNFAIL_BAD = 8;

    // RESUMEN DEL CONSUMIDOR POR EVENTO: NO INICIADO O SIN MAPEO = NEUTRAL HONESTO, NUNCA UN VERDE LIMPIO EN CERO
    public static State etwEventsState(Etw.Events e) {
        if (e == null || !e.started() || !e.mapped()) return State.NEUTRAL;
        if (e.retrans() >= RETRANS_BAD || e.rstIn() >= RST_IN_BAD || e.connFail() >= CONNFAIL_BAD) return State.BAD;
        if (e.retrans() >= RETRANS_AMBER || e.rstIn() >= RST_IN_AMBER || e.rstOut() >= RST_OUT_AMBER
                || e.connFail() >= CONNFAIL_AMBER) return State.AMBER;
        return State.GOOD;
    }

    public static String etwEventsText(Etw.Events e) {
        if (e == null) return "Sin resumen de eventos ETW";
        if (!e.started()) return "Consumidor ETW no iniciado · código " + e.code() + " (requiere elevación)";
        if (!e.mapped()) return "Consumidor ETW sin mapeo de eventos";
        return "Ventana " + e.elapsedMs() + " ms · " + e.eventsSeen() + " eventos · " + e.retrans()
                + " retransm · RST " + e.rstIn() + " ent/" + e.rstOut() + " sal · " + e.connFail() + " fallos de conexión";
    }

    // ===================== TITULAR AGREGADO (T3) =====================

    // PEOR-DE(TLS, MANIPULACION DNS) COMO TITULAR DE LA SECCION "INTERFERENCIA"
    // dnsManipulation: true SI ALGUN RESOLVER TIENE hijack O divergent, false SI NINGUNO, null SI AUN NO SE MIDIO
    public static State headlineState(TlsInspect.State tlsOverall, Boolean dnsManipulation) {
        State tls = tlsState(tlsOverall);
        // "SIN MEDIR" NO ES "LIMPIO": UN TITULAR EN VERDE ANTES DEL PRIMER BARRIDO SERIA UNA AFIRMACION FALSA
        State dns = dnsManipulation == null ? State.NEUTRAL : dnsManipulation ? State.BAD : State.GOOD;
        return severity(tls) > severity(dns) ? tls : dns;
    }

    public static String headlineText(TlsInspect.State tlsOverall, Boolean dnsManipulation) {
        String tlsPart = tlsOverall == null ? "TLS sin medir" : tlsText(tlsOverall);
        String dnsPart = dnsManipulation == null ? "DNS sin medir"
                : dnsManipulation ? "Manipulación DNS detectada — ver Salud de DNS" : "DNS sin manipulación detectada";
        return tlsPart + " · " + dnsPart;
    }

    // SEVERIDAD PARA COMPARAR ESTADOS (MISMA ESCALA QUE DnsPills)
    private static int severity(State s) {
        return switch (s) {
            case GOOD -> 0;
            case NEUTRAL -> 1;
            case AMBER -> 2;
            case BAD -> 3;
        };
    }

    // ===================== SELLO DE TIEMPO =====================

    static String measuredAt(long epochMs) {
        if (epochMs <= 0) return "";
        return "medido a las " + HM.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()));
    }
}
