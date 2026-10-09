package mx.nexus.diagnosis.config;

// TIEMPOS EDITABLES DE DIAGNÓSTICO, CON UNIDADES Y LÍMITES COMPARTIDOS POR ARCHIVO E INTERFAZ.
public enum Timing {
    GATEWAY_INTERVAL("monitor.gateway.interval.s", "Monitorización", "Comprobación de puerta de enlace", "s", 1, 3600),
    EYE_INTERVAL("monitor.ipv6.interval.s", "Monitorización", "Comprobación de Internet IPv4 / IPv6", "s", 1, 3600),
    LAN_INTERVAL("monitor.lan.interval.ms", "Monitorización", "Contadores y conflictos LAN", "ms", 500, 60000),
    ADAPTER_INTERVAL("monitor.adapters.interval.s", "Monitorización", "Estado de adaptadores", "s", 1, 3600),
    DNS_INTERVAL("dns.interval.s", "Monitorización", "Resolución DNS", "s", 1, 3600),
    DNS_SECURITY_INTERVAL("dns.security.interval.s", "Monitorización", "Seguridad DNS", "s", 5, 86400),
    DEVICE_INTERVAL("topology.local.interval.s", "Monitorización", "Dispositivos locales", "s", 1, 3600),
    UPSTREAM_INTERVAL("topology.upstream.interval.s", "Monitorización", "Topología hacia el operador", "s", 5, 86400),
    MULTI_WAN_INTERVAL("multiwan.interval.s", "Monitorización", "Multi-WAN", "s", 1, 3600),
    IDENTITY_INTERVAL("identity.interval.s", "Monitorización", "IP pública y proveedor", "s", 5, 3600),
    INTERFERENCE_INTERVAL("interference.interval.s", "Monitorización", "TLS, proxy y servicios", "s", 5, 3600),
    HARDWARE_INTERVAL("nic.interval.s", "Monitorización", "Hardware y errores de NIC", "s", 5, 3600),
    PMTU_INTERVAL("pmtu.interval.s", "Monitorización", "MTU de ruta", "s", 5, 3600),
    DNS_TIMEOUT("dns.timeout.ms", "Tiempos de espera de sondas", "Consulta DNS", "ms", 100, 60000),
    TRACE_TIMEOUT("traceroute.timeout.ms", "Tiempos de espera de sondas", "Salto de traceroute", "ms", 100, 60000),
    PMTU_TIMEOUT("pmtu.timeout.ms", "Tiempos de espera de sondas", "Sonda MTU de ruta", "ms", 100, 60000),
    EYE_CONNECT_TIMEOUT("ipv6.connect.timeout.ms", "Tiempos de espera de sondas", "Conexión TCP IPv4 / IPv6", "ms", 100, 60000),
    EYE_TLS_TIMEOUT("ipv6.tls.timeout.ms", "Tiempos de espera de sondas", "Negociación TLS IPv4 / IPv6", "ms", 100, 60000),
    EYE_BUDGET("ipv6.budget.ms", "Tiempos de espera de sondas", "Ronda total IPv4 / IPv6", "ms", 500, 180000),
    STUN_TIMEOUT("multiwan.timeout.ms", "Tiempos de espera de sondas", "Fase DNS / STUN Multi-WAN", "ms", 100, 60000),
    WAN_TRACE_BUDGET("topology.wan.budget.ms", "Red local", "Trazas de rutas WAN observadas", "ms", 1000, 60000),
    TLS_CONNECT_TIMEOUT("tls.connect.timeout.ms", "Tiempos de espera de sondas", "Conexión de inspección TLS", "ms", 100, 60000),
    TLS_HANDSHAKE_TIMEOUT("tls.handshake.timeout.ms", "Tiempos de espera de sondas", "Negociación de inspección TLS", "ms", 100, 60000),
    TLS_BUDGET("tls.budget.ms", "Tiempos de espera de sondas", "Ronda total de inspección TLS", "ms", 500, 180000),
    HTTP_TIMEOUT("http.timeout.ms", "Tiempos de espera de sondas", "Identidad pública / RDAP / proxy HTTP", "ms", 100, 60000),
    IDENTITY_DNS_TIMEOUT("identity.dns.timeout.ms", "Tiempos de espera de sondas", "Identidad pública / ASN por DNS", "ms", 100, 60000),
    DEVICE_ICMP_TIMEOUT("topology.icmp.timeout.ms", "Red local", "Sonda ICMP de dispositivo", "ms", 100, 5000),
    DEVICE_TCP_TIMEOUT("topology.tcp.timeout.ms", "Red local", "Sonda TCP de dispositivo", "ms", 100, 5000),
    DEVICE_MDNS_TIMEOUT("topology.mdns.timeout.ms", "Red local", "Descubrimiento ADB", "ms", 100, 5000),
    ROUTER_HTTP_TIMEOUT("topology.http.timeout.ms", "Red local", "Identidad HTTP del router", "ms", 100, 10000),
    NAME_TIMEOUT("topology.name.timeout.ms", "Red local", "Nombre local NBNS / mDNS", "ms", 100, 5000),
    DEVICE_SERVICE_TIMEOUT("topology.service.timeout.ms", "Red local", "Identidad IPP / SNMP y portales", "ms", 200, 10000),
    ENRICH_BUDGET("topology.enrich.budget.s", "Red local", "Ronda de identificación de dispositivos", "s", 1, 300),
    PORT_TIMEOUT("ports.timeout.ms", "Red local", "Conexión de escaneo de puertos", "ms", 100, 2000),
    CONFLICT_RETENTION("lan.conflict.retention.s", "Red local", "Ventana de observación de conflictos", "s", 5, 3600),
    NIC_SAMPLE("nic.sample.ms", "Red local", "Muestra de errores de NIC", "ms", 500, 60000),
    BLOAT_INTERVAL("bufferbloat.interval.ms", "Tiempos de ancho de banda", "Intervalo de sonda de bufferbloat", "ms", 100, 5000),
    BLOAT_TIMEOUT("bufferbloat.timeout.ms", "Tiempos de ancho de banda", "Espera de la sonda de latencia", "ms", 100, 5000),
    BLOAT_BASELINE("bufferbloat.baseline.ms", "Tiempos de ancho de banda", "Referencia de bufferbloat", "ms", 1000, 60000),
    BW_AUTO_INTERVAL("bandwidth.auto.interval.s", "Tiempos de ancho de banda", "Espera entre pruebas automáticas", "s", 60, 604800),
    BW_CONNECT_TIMEOUT("bandwidth.connect.timeout.ms", "Tiempos de ancho de banda", "Conexión de ancho de banda", "ms", 100, 60000),
    BW_CONTROL_TIMEOUT("bandwidth.control.timeout.ms", "Tiempos de ancho de banda", "Lectura de control de iPerf", "ms", 100, 60000),
    BW_DATA_TIMEOUT("bandwidth.data.timeout.ms", "Tiempos de ancho de banda", "Lectura de datos de iPerf", "ms", 100, 60000),
    DEEP_INTERVAL("deep.interval.s", "Diagnóstico profundo", "Intervalo entre diagnósticos", "s", 30, 3600),
    ETW_SAMPLE("deep.etw.sample.ms", "Diagnóstico profundo", "Muestra de contadores ETW", "ms", 500, 30000),
    ETW_EVENTS("deep.etw.events.ms", "Diagnóstico profundo", "Captura de eventos ETW", "ms", 500, 30000),
    DHCP_WINDOW("deep.dhcp.window.ms", "Diagnóstico profundo", "Ventana de observación DHCP", "ms", 1000, 30000),
    DHCP_RETRY("deep.dhcp.retry.ms", "Diagnóstico profundo", "Espera entre reintentos DHCP", "ms", 200, 5000);

    private final String key, group, label, unit;
    private final int min, max;

    Timing(String key, String group, String label, String unit, int min, int max) {
        this.key = key;
        this.group = group;
        this.label = label;
        this.unit = unit;
        this.min = min;
        this.max = max;
    }

    public String key() {
        return key;
    }

    public String group() {
        return group;
    }

    public String label() {
        return label;
    }

    public String unit() {
        return unit;
    }

    public int initial() {
        return Settings.defaultInt(key);
    }

    public int min() {
        return min;
    }

    public int max() {
        return max;
    }

    public int clamp(int value) {
        return Math.max(min, Math.min(max, value));
    }

    public long millis(int value) {
        return (long) clamp(value) * (unit.equals("s") ? 1000 : 1);
    }
}
