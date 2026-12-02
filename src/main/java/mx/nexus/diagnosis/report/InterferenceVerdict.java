package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Wfp;

import java.util.ArrayList;
import java.util.List;

/** Mapeo puro de TLS, raíces, proxy, servicios, ETW y diagnóstico profundo a estados y texto, sin depender de JavaFX. */
public final class InterferenceVerdict {
    private InterferenceVerdict() {}

    // ===================== TLS =====================

    /** Devuelve el estado de TLS, donde solo la intercepción y el interceptor no confiable son alarma. */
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

    /** Devuelve el texto en español del veredicto TLS. */
    public static String tlsText(TlsInspect.State s) {
        if (s == null) return "Sin medir";
        return switch (s) {
            case CLEAN -> "Sin interceptación TLS";
            case ANCHOR_GAP -> "Inconclusivo: desfase de generación cacerts";
            case DISTRUSTED_BY_WINDOWS -> "Nota: ancla confiada por cacerts, rechazada por Windows";
            case INTERCEPTED -> "Interceptación TLS detectada";
            case UNTRUSTED_INTERCEPTOR -> "Interceptor no confiable: cadena rechazada por ambas tiendas";
            case UNREACHABLE -> "Sin alcance: no se pudo medir";
        };
    }

    /** Devuelve la severidad del veredicto TLS, donde solo las alarmas reales dan "alarm". */
    public static String tlsSeverityLabel(TlsInspect.State s) {
        if (s == null) return "neutral";
        return switch (s) {
            case CLEAN -> "neutral";
            case ANCHOR_GAP -> "precaución";
            case DISTRUSTED_BY_WINDOWS -> "neutral";
            case INTERCEPTED, UNTRUSTED_INTERCEPTOR -> "alarma";
            case UNREACHABLE -> "neutral";
        };
    }

    /** Devuelve el estado de una cadena TLS. */
    public static State chainState(TlsInspect.Chain c) {
        return tlsState(c.state());
    }

    /** Devuelve el texto de estado de una cadena TLS. */
    public static String chainStateText(TlsInspect.Chain c) {
        return tlsText(c.state());
    }

    // ===================== ROOT STORE =====================

    /** Devuelve alarma si hay al menos una raíz sospechosa. */
    public static State suspiciousState(int count) {
        return count > 0 ? State.BAD : State.GOOD;
    }

    /** Devuelve alarma si hay raíces instaladas por el usuario, señal fuerte de interceptación local. */
    public static State userInstalledState(int count) {
        return count > 0 ? State.BAD : State.GOOD;
    }

    /** Devuelve neutral siempre, porque las raíces legacy caducadas son normales en Windows. */
    public static State expiredState(List<RootStore.RootCert> suspicious) {
        // SOLO ES ALARMA SI ALGUNA CADUCADA TAMBIEN ES SOSPECHOSA
        for (RootStore.RootCert s: suspicious) if (s.expired()) return State.BAD;
        return State.NEUTRAL;
    }

    /** Devuelve el peor estado entre las raíces sospechosas y las instaladas por el usuario. */
    public static State rootsOverall(RootStore.Audit a) {
        if (a == null) return State.NEUTRAL;
        if (!a.suspicious().isEmpty() || !a.userInstalled().isEmpty()) return State.BAD;
        return State.GOOD;
    }

    /** Devuelve el resumen en texto de la auditoría del almacén de raíces. */
    public static String rootsText(RootStore.Audit a) {
        if (a == null) return "Sin auditoría";
        if (!a.userInstalled().isEmpty()) return a.userInstalled().size() + " raíz(ces) instalada(s) por el usuario";
        if (!a.suspicious().isEmpty()) return a.suspicious().size() + " raíz(ces) sospechosa(s)";
        return "Almacén limpio";
    }

    // ===================== PROXY / PAC / WPAD =====================

    /** Devuelve el estado del proxy, neutral por defecto y con cautela si la autodetección WPAD resuelve. */
    public static State proxyState(ProxyConfig.ProxyState ps) {
        if (ps == null) return State.NEUTRAL;
        if (ps.wpadResolves()) return State.AMBER;
        for (ProxyConfig.Proxy p: ps.configs()) if (p.enabled()) return State.NEUTRAL;
        return State.GOOD;
    }

    /** Devuelve el texto del estado del proxy. */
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
        if (ps.wpadResolves()) return "WPAD activo: algo contesta wpad en esta red";
        if (anyProxy) return "Proxy activo: " + String.join(", ", parts);
        if (anyAutoDetect) return "WPAD activo: valor por defecto de Windows, sin respuesta WPAD en esta red";
        return "Sin proxy configurado";
    }

    /** Devuelve el estado informativo de la autodetección WPAD. */
    public static State wpadState(ProxyConfig.ProxyState ps) {
        if (ps == null) return State.NEUTRAL;
        if (ps.wpadResolves()) return State.AMBER;
        return State.NEUTRAL;
    }

    /** Devuelve el texto de la autodetección WPAD. */
    public static String wpadText(ProxyConfig.ProxyState ps) {
        if (ps == null) return "Sin datos";
        boolean autoDetect = false;
        for (ProxyConfig.Proxy p: ps.configs())
            if (p.autoDetect()) {
                autoDetect = true;
                break;
            }
        if (!autoDetect) return "WPAD desactivado";
        if (ps.wpadResolves()) return "WPAD activo: algo contesta wpad en esta red (¿quién?)";
        return "WPAD activo: valor por defecto de Windows, sin respuesta WPAD en esta red";
    }

    // ===================== SERVICIOS DE RED =====================

    /** Devuelve el estado global de los servicios de red, crítico si BFE está detenido y con cautela si otro servicio automático lo está. */
    public static State serviceOverallState(List<NetServices.Service> services, boolean wifiPresent) {
        if (services == null || services.isEmpty()) return State.NEUTRAL;
        List<NetServices.Service> down = NetServices.stoppedButShouldRun(services, wifiPresent);
        if (down.isEmpty()) return State.GOOD;
        for (NetServices.Service s: down) if ("BFE".equals(s.name())) return State.BAD;
        return State.AMBER;
    }

    /** Devuelve el texto del estado global de los servicios de red. */
    public static String serviceOverallText(List<NetServices.Service> services, boolean wifiPresent) {
        if (services == null || services.isEmpty()) return "Sin datos de servicios";
        List<NetServices.Service> down = NetServices.stoppedButShouldRun(services, wifiPresent);
        if (down.isEmpty()) return "Todos los servicios vigilados están en ejecución";
        List<String> names = new ArrayList<>();
        for (NetServices.Service s: down) names.add(s.name());
        return "Detenido(s): " + String.join(", ", names);
    }

    /** Devuelve el estado de un servicio, verde si corre, rojo si está detenido en automático y neutral si está detenido en manual. */
    public static State serviceState(NetServices.Service s) {
        if (s.running()) return State.GOOD;
        if (s.stopped() && s.automatic()) return State.BAD;
        if (s.stopped()) return State.NEUTRAL;
        return State.AMBER;
    }

    /** Devuelve el texto del estado de un servicio. */
    public static String serviceStateText(NetServices.Service s) {
        return s.stateText() + " (" + s.startTypeText() + ")";
    }

    // ===================== ETW =====================

    /** Devuelve el estado de ETW, informativo si no está disponible y efectivo si una muestra del helper ya lo demostró. */
    public static State etwState(Etw.EtwCapability cap, Etw.Sample proven) {
        if (proven != null && proven.started()) return State.GOOD;
        if (cap == null) return State.NEUTRAL;
        return cap.available() ? State.GOOD : State.NEUTRAL;
    }

    /** Devuelve el texto del estado de ETW. */
    public static String etwText(Etw.EtwCapability cap, Etw.Sample proven) {
        if (proven != null && proven.started())
            return "Seguimiento profundo disponible (mediante servicio auxiliar elevado)";
        if (cap == null) return "Sin datos de capacidad ETW";
        if (cap.available()) return "Seguimiento profundo disponible";
        return "Seguimiento profundo requiere elevación";
    }

    // ===================== DIAGNOSTICO PROFUNDO =====================

    /** Devuelve el estado del diagnóstico profundo. */
    public static State deepState(DeepDiagnosis.DeepResult r) {
        if (r == null) return State.NEUTRAL;
        return switch (r.state()) {
            case OK -> State.GOOD;
            case REQUIRES_ELEVATION -> State.AMBER;
            case FAILED -> State.BAD;
        };
    }

    /** Devuelve el texto del diagnóstico profundo. */
    public static String deepText(DeepDiagnosis.DeepResult r) {
        if (r == null) return "Sin ejecutar";
        return switch (r.state()) {
            case OK -> "Motor WFP abierto · código " + r.wfpCode();
            case REQUIRES_ELEVATION -> "Motor WFP no abierto · código " + r.wfpCode() + " (requiere elevación)";
            case FAILED -> "Falló el diagnóstico profundo";
        };
    }

    /** Devuelve el estado de la auditoría de doble enlace, donde un puente real con dos medios activos es riesgo L2 y el reenvío queda con cautela. */
    public static State bridgeState(BridgeAudit.Audit audit) {
        if (audit == null) return State.NEUTRAL;
        return switch (audit.verdict()) {
            case CLEAN, DUAL_NO_RELAY -> State.GOOD;
            case BRIDGE_PRESENT, ROUTING_ACTIVE -> State.AMBER;
            case BRIDGE_RISK -> State.BAD;
            case UNKNOWN -> State.NEUTRAL;
        };
    }

    /** Devuelve el texto de la auditoría de doble enlace. */
    public static String bridgeText(BridgeAudit.Audit audit) {
        if (audit == null) return "Sin verificar";
        return switch (audit.verdict()) {
            case CLEAN -> "Sin puente ni doble enlace";
            case DUAL_NO_RELAY -> "Doble enlace sin puente";
            case BRIDGE_PRESENT -> "Puente de red activo";
            case BRIDGE_RISK -> "Puente activo con Ethernet y Wi-Fi";
            case ROUTING_ACTIVE -> "Reenvío o ICS activo";
            case UNKNOWN -> "Verificación incompleta";
        };
    }

    /** Devuelve el detalle de la auditoría de doble enlace con una línea por hecho. */
    public static String bridgeDetail(BridgeAudit.Audit audit) {
        if (audit == null || audit.reason() == null || audit.reason().isBlank())
            return "Auditoría de puente sin datos";
        return audit.reason().replace(" · ", "\n");
    }

    /** Devuelve el estado informativo del resumen de filtros WFP, verde si se leyeron todas las capas. */
    public static State filtersState(Wfp.FilterSummary f) {
        if (f == null || !f.opened()) return State.NEUTRAL;
        // CUALQUIER CAPA ALE DENEGADA (code!=0) ES LECTURA PARCIAL: AMBAR, NUNCA UN "SIN FILTROS" LIMPIO EN VERDE
        if (f.code() != 0) return State.AMBER;
        return f.total() > 0 ? State.GOOD : State.NEUTRAL;
    }

    /** Devuelve el texto del resumen de filtros WFP. */
    public static String filtersText(Wfp.FilterSummary f) {
        if (f == null) return "Sin resumen de filtros";
        if (!f.opened()) return "Motor WFP no abierto · código " + f.code() + " (requiere elevación)";
        if (f.total() == 0 && f.code() != 0)
            return "Filtros ALE no legibles · código " + f.code() + " (requiere elevación)";
        if (f.total() == 0) return "Sin filtros en las capas ALE de autorización";
        StringBuilder b = new StringBuilder();
        b.append(f.blocking()).append(" bloqueos de ").append(f.total()).append(" filtros ALE");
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

    /** Devuelve el estado de la muestra ETW del helper elevado, verde si arrancó y neutral si requiere elevación. */
    public static State etwSampleState(Etw.Sample s) {
        if (s == null) return State.NEUTRAL;
        return s.started() ? State.GOOD : State.NEUTRAL;
    }

    /** Devuelve el texto de la muestra ETW. */
    public static String etwSampleText(Etw.Sample s) {
        if (s == null) return "Sin muestra ETW";
        if (!s.started()) return "Sesión ETW no iniciada · código " + s.code() + " (requiere elevación)";
        String prov = s.providerEnabled() ? "proveedor TCPIP activo" : "proveedor no enlazado";
        return "Sesión ETW " + s.elapsedMs() + " ms · " + prov + " · " + s.buffersWritten()
                + " búferes, " + s.eventsLost() + " eventos perdidos";
    }

    // ===================== EVENTOS ETW =====================

    // UMBRALES HEURISTICOS SOBRE LA VENTANA DE ~3s (Etw.EVENTS_MS): UN RST/REINTENTO SUELTO ES NORMAL, NUNCA ALARMA.
    // AMBAR = ENLACE QUE SUFRE; ROJO = ENLACE CLARAMENTE ENFERMO. EL RST SALIENTE ES MENOS DIAGNOSTICO: SOLO AMBAR
    private static final long RETRANS_AMBER = 10, RETRANS_BAD = 40;
    private static final long RST_IN_AMBER = 5, RST_IN_BAD = 20;
    private static final long RST_OUT_AMBER = 10;
    private static final long CONNFAIL_AMBER = 2, CONNFAIL_BAD = 8;

    /** Devuelve el estado del consumidor de eventos ETW, neutral si no inició o no tiene mapeo. */
    public static State etwEventsState(Etw.Events e) {
        if (e == null || !e.started() || !e.mapped()) return State.NEUTRAL;
        if (e.retrans() >= RETRANS_BAD || e.rstIn() >= RST_IN_BAD || e.connFail() >= CONNFAIL_BAD) return State.BAD;
        if (e.retrans() >= RETRANS_AMBER || e.rstIn() >= RST_IN_AMBER || e.rstOut() >= RST_OUT_AMBER
                || e.connFail() >= CONNFAIL_AMBER) return State.AMBER;
        return State.GOOD;
    }

    /** Devuelve el texto del consumidor de eventos ETW. */
    public static String etwEventsText(Etw.Events e) {
        if (e == null) return "Sin resumen de eventos ETW";
        if (!e.started()) return "Consumidor ETW no iniciado · código " + e.code() + " (requiere elevación)";
        if (!e.mapped()) return "Consumidor ETW sin mapeo de eventos";
        return "Ventana " + e.elapsedMs() + " ms · " + e.eventsSeen() + " eventos · " + e.retrans()
                + " retransm · RST " + e.rstIn() + " ent/" + e.rstOut() + " sal · " + e.connFail() + " fallos de conexión";
    }

}
