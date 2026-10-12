package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.component.Traceroute;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.component.ProxyConfig;
import mx.nexus.diagnosis.component.TlsInspect;
import mx.nexus.diagnosis.data.DnsHealth;
import mx.nexus.diagnosis.component.Eyeballs;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.EventLog;
import mx.nexus.diagnosis.data.LanAnomalies;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.component.SystemInfo;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Hop;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.PublicIdentity;
import mx.nexus.diagnosis.data.Segment;
import mx.nexus.diagnosis.data.TopologyUpstream;
import mx.nexus.diagnosis.data.WanPath;
import java.util.List;

// MODELO INMUTABLE DE MEDICIONES: SECCIÓN NULA = SIN MEDIR; SECCIÓN VACÍA = MEDIDA SIN RESULTADOS.
// LOS INSTANTES USAN MILISEGUNDOS DESDE EPOCH; LOS TEXTOS SON ESPAÑOLES Y LOS ESTADOS NOMBRAN VEREDICTOS.
public record DiagnosisReport(ReportMeta meta, Identity identity, WanAnalysis wans,
                              LocalConfig localConfig, Ping ping,
                              Trace trace, Bufferbloat bufferbloat, Bandwidth bandwidth, Pmtu pmtu,
                              DualStack dualStack, Hardware hardware, Lan lan, DnsChecks dnsChecks, Dns dns,
                              Interference interference, Topology topology, PortScan portScan,
                              EffectiveSettings settings, EventHistory events, LogExcerpt log) {

    // METADATOS DE GENERACION Y ENTORNO; SIEMPRE PRESENTE (EL REPORTE SIEMPRE TIENE INSTANTE Y EQUIPO).
    public record ReportMeta(long at, String app, String version, String host, String os, String arch, String java) {}

    // IDENTIDAD: LA PUBLICA, LA CADENA ASCENDENTE DE LA TRAZA (NULL SI NO SE MIDIO), IP LOCAL Y GATEWAY, Y EL VEREDICTO
    // CGNAT CON LOS CRITERIOS QUE SE CUMPLIERON CONTRA TODOS LOS HECHOS RETENIDOS (NO SOLO LA TRAZA).
    public record Identity(long at, PublicIdentity external, TopologyUpstream upstream, Ip localV4, Ip gatewayV4,
                           boolean cgnat, List<CgnatReason> cgnatReasons) {
        public Identity {
            cgnatReasons = List.copyOf(cgnatReasons);
        }
    }

    // UN CRITERIO CGNAT QUE DISPARO, CON SU CODIGO Y SU TEXTO EN ESPAÑOL DEL MAPEADOR.
    public record CgnatReason(String code, String text) {}

    // CONEXIONES CON SUS WAN VALIDADAS (RUTA PRIVADA → IP PÚBLICA) TAL COMO LAS PUBLICA LA FOTO CANÓNICA.
    public record WanAnalysis(long at, List<WanPath> paths) {
        public WanAnalysis {
            paths = List.copyOf(paths);
        }
    }

    // CONFIGURACION LOCAL: LOS ADAPTADORES CON SU PRIMARIO Y LA TABLA DE RUTAS, Y SI HAY RUTAS IPV4 EN CONFLICTO.
    public record LocalConfig(long at, Adapter.Snapshot adapters, boolean defaultRouteConflictV4) {}

    // ESTADISTICAS DE LATENCIA DE LA VENTANA DE PING, CON EL DESTINO Y LA FAMILIA MEDIDOS.
    public record Ping(long at, String host, String family, int last, int min, int avg, int max, int jitter,
                       int loss, List<Double> series) {
        public Ping {
            series = List.copyOf(series);
        }
    }

    // TRAZA HACIA EL DESTINO: LOS SALTOS QUE RESPONDIERON O NO, CON SU RTT YA FORMATEADO.
    public record Trace(long at, String host, String family, List<Hop> hops, List<Traceroute.Leg> legs) {
        public Trace {
            hops = List.copyOf(hops);
            legs = legs == null ? List.of() : List.copyOf(legs);
        }
    }

    // BUFFERBLOAT: LINEA BASE, HINCHAZON POR FASE, P95 Y LA NOTA WAVEFORM CON SU ESTADO.
    public record Bufferbloat(long at, String grade, State gradeState, int baselineMs, int downBloatMs,
                              int upBloatMs, int p95Down, int p95Up, boolean upPresent) {}

    // ANCHO DE BANDA: VELOCIDADES MEDIDAS (O ESTADO FALLIDO HONESTO), JITTER Y LAS LINEAS DE TASA LEGIBLES.
    public record Bandwidth(long at, String server, String family, boolean ok, String reason, Double dlMbps,
                            Double ulMbps, Double jitterMs, String dlRate, String ulRate) {}

    // PATH MTU: EL VALOR MEDIDO, EL VEREDICTO CON SU TEXTO/ESTADO, LA FIRMA PPPOE Y LAS MTU POR FAMILIA.
    public record Pmtu(long at, String target, int mtu, String verdict, String verdictText, String reason, State state,
                       String pppoeHint, int mtuV4, int mtuV6) {}

    // DOBLE PILA Y HAPPY EYEBALLS: VEREDICTO GRUESO CON SEÑALES, VEREDICTO FINO Y LAS CARRERAS POR ANCLA.
    public record DualStack(long at, String verdict, String verdictText, State state, boolean hasGlobalV6,
                            boolean hasV6Gateway, boolean hasV6Dns, boolean v6Egress, String eyeVerdict,
                            String eyeText, State eyeState, int v4AvgMs, int v6AvgMs, int v4Ok, int v6Ok,
                            int v6Resolved, List<EyeRace> races) {
        public DualStack {
            races = List.copyOf(races);
        }
    }

    // UNA CARRERA DE UN ANCLA CON EL TEXTO Y EL ESTADO DEL MAPEADOR DE CADA PIERNA; NULL SI ESA PIERNA NO EXISTE.
    public record EyeRace(Eyeballs.Race race, String v4Text, State v4State, String v6Text, State v6State) {}

    // HARDWARE: SALUD DEL NIC ACTIVO (ANULABLE) Y ESTADO DEL RADIO WI-FI.
    public record Hardware(long at, Nic nic, Wifi wifi) {}

    // SALUD DEL NIC ACTIVO (ADAPTADOR, CONTADORES, DISPOSITIVO Y TASAS) CON LOS VEREDICTOS DEL MAPEADOR PARA EL MEDIO,
    // EL AÑO Y LA ANTIGUEDAD DEL CONTROLADOR Y LOS CONTADORES DE ERRORES.
    public record Nic(SystemInfo.NicHealth health, State mediaState, int driverYear, State driverState, State counterState) {}

    // RADIO WI-FI: ESTADO MEDIDO, SEÑAL ACTUAL (POR EL ESCANEO SI LO HAY), OCUPACION ESTIMADA DEL CANAL Y LOS BSSID
    // CONSOLIDADOS ENTRE BANDAS.
    public record Wifi(WifiState state, int signalPct, int contention, State congestionState,
                       List<WifiState.AccessPoint> accessPoints) {
        public Wifi {
            accessPoints = List.copyOf(accessPoints);
        }
    }

    // ANOMALIAS OBSERVADAS EN LA LAN CON EL NIVEL AGREGADO, EL NIVEL DEL SONDEO DHCP Y SI SUS RESPONDEDORES
    // ANUNCIARON CONFIGURACIONES DE RED DIFERENTES.
    public record Lan(LanAnomalies anomalies, LanAnomalies.Level level, LanAnomalies.Level dhcpLevel,
                      boolean dhcpConfigurationsDiffer) {}

    // SALUD DNS POR RESOLVER, CON LOS AGREGADOS DEL PEOR CASO Y SI HUBO MANIPULACION.
    public record Dns(long at, String hostname, boolean manipulation, State dohAggregate, State dotAggregate,
                      State dnssecAggregate, State leaksAggregate, List<DnsResolver> resolvers) {
        public Dns {
            resolvers = List.copyOf(resolvers);
        }
    }

    // ÚLTIMA COMPROBACIÓN DNS ORDINARIA, SEPARADA DEL BARRIDO DE SEGURIDAD Y AGRUPADA POR RESOLVER.
    public record DnsChecks(long at, String hostname, List<DnsMeasurement> resolvers) {
        public DnsChecks {
            resolvers = List.copyOf(resolvers);
        }
    }

    // CONTADORES Y LATENCIAS CRUDAS DE LA COMPROBACIÓN DE REGISTROS Y DE SU CONSULTA DNSSEC.
    public record DnsMeasurement(long at, String name, Ip ip, int ok, int total, Double averageMs,
                                 double dnssecMs, boolean ad, boolean dnssecFail) {}

    // SALUD MEDIDA DE UN RESOLVER CON LOS ESTADOS DEL MAPEADOR PARA DOH, DOT, DNSSEC Y EL CANAL DNS/53.
    public record DnsResolver(DnsHealth health, State dohState, State dotState, State dnssecState, State leaksState) {}

    // INTERFERENCIA: TLS, RAICES, PROXY/WPAD, SERVICIOS, ETW Y EL DIAGNOSTICO PROFUNDO.
    public record Interference(long at, TlsInspect.State tlsOverall, String tlsText,
                               String tlsSeverity, List<String> flaggedHosts, List<TlsChainRow> chains, Roots roots,
                               State proxyState, String proxyText, State wpadState, String wpadText,
                               boolean wpadResolves, String pacProbe, List<ProxyConfig.Proxy> proxies, State serviceState,
                               String serviceText, List<Service> services, State etwState, String etwText,
                               boolean etwAvailable, String etwReason, Deep deep) {
        public Interference {
            flaggedHosts = List.copyOf(flaggedHosts);
            chains = List.copyOf(chains);
            proxies = List.copyOf(proxies);
            services = List.copyOf(services);
        }
    }

    // RESULTADO POR HOST DE LA INSPECCION TLS CON EL TEXTO DE SU ESTADO.
    public record TlsChainRow(TlsInspect.Chain chain, String stateText) {}

    // AUDITORIA DEL ALMACEN DE RAICES: TOTALES, SOSPECHOSAS/INSTALADAS POR EL USUARIO Y EL RESUMEN.
    public record Roots(State overall, String text, int lmTotal, int cuTotal, int userInstalled,
                        int outsideBaseline, int suspicious, int expired, List<RootCert> suspiciousCerts) {
        public Roots {
            suspiciousCerts = List.copyOf(suspiciousCerts);
        }
    }

    // UNA RAIZ SOSPECHOSA LISTADA EN EL REPORTE Y SI YA HABIA CADUCADO AL GENERARLO.
    public record RootCert(RootStore.RootCert cert, boolean expired) {}

    // UN SERVICIO DE RED VIGILADO CON EL TEXTO Y EL ESTADO DEL MAPEADOR.
    public record Service(NetServices.Service service, String stateText, State state) {}

    // DIAGNÓSTICO PROFUNDO: PUENTE/REENVÍO, MOTOR WFP, FILTROS ALE Y PROVEEDORES, MUESTRA ETW Y EVENTOS.
    // RETRANSMISIONES, RST Y FALLOS DE CONEXIÓN CONSERVAN TEXTO Y ESTADO; SIN MEDIR QUEDAN NEUTROS.
    public record Deep(long at, DeepDiagnosis.State state, String text, boolean wfpEngineOpened, int wfpCode,
                       String filtersText, State filtersState, boolean filtersOpened, int filtersTotal,
                       int filtersBlocking, boolean filtersCapped, List<DeepProvider> filterProviders,
                       String etwText, State etwState, boolean etwStarted, boolean etwProviderEnabled,
                       int etwElapsedMs, long etwBuffersWritten, long etwEventsLost, int etwCode,
                       String etwEventsText, State etwEventsState, boolean etwEventsStarted, boolean etwEventsMapped,
                       long etwEventsSeen, long etwRetrans, long etwRstIn, long etwRstOut, long etwConnFail,
                       int etwEventsCode, BridgeRisk bridge) {
        public Deep {
            filterProviders = List.copyOf(filterProviders);
        }
    }

    // UN PROVEEDOR DE FILTROS WFP (FIREWALL/AV/VPN O WINDOWS) Y CUANTOS FILTROS BLOCK POSEE EN LAS CAPAS ALE.
    public record DeepProvider(String name, int blocking) {}

    // AUDITORÍA DE DOBLE ENLACE: CONSERVA CADA SUPERFICIE MEDIDA PARA NO CONFUNDIR AUSENCIA CON FALLO DE LECTURA.
    public record BridgeRisk(State state, String text, BridgeAudit.Verdict verdict, String reason, boolean ethernetActive,
                             boolean wifiActive, boolean sameSubnet, boolean bridgeMeasured, boolean bridgePresent,
                             boolean sharingMeasured, boolean sharingEnabled, boolean forwardingMeasured,
                             boolean forwardingEnabled, List<String> ethernet, List<String> wifi, List<String> bridges,
                             List<String> sharedConnections, List<String> forwardingInterfaces) {
        public BridgeRisk {
            ethernet = List.copyOf(ethernet);
            wifi = List.copyOf(wifi);
            bridges = List.copyOf(bridges);
            sharedConnections = List.copyOf(sharedConnections);
            forwardingInterfaces = List.copyOf(forwardingInterfaces);
        }
    }

    // TOPOLOGIA: TRAMOS DESCUBIERTOS CON SUS DISPOSITIVOS YA ENRIQUECIDOS (OUI + DNS INVERSO + TIPO) Y SUS WAN.
    public record Topology(long at, List<Segment> subnets) {
        public Topology {
            subnets = List.copyOf(subnets);
        }
    }

    // RESUMEN COMPLETO DEL ÚLTIMO ESCANEO TCP Y LOS PUERTOS ABIERTOS CONSERVADOS POR LA INTERFAZ.
    public record PortScan(long at, Ip address, int firstPort, int lastPort, int started, int tested,
                           int open, int closed, int errors, boolean cancelled, List<Integer> openPorts) {
        public PortScan {
            openPorts = List.copyOf(openPorts);
        }
    }

    // FOTO AGRUPADA DE LOS AJUSTES EFECTIVOS USADOS POR LAS SONDAS AL GENERAR EL REPORTE.
    public record EffectiveSettings(long at, List<SettingGroup> groups) {
        public EffectiveSettings {
            groups = List.copyOf(groups);
        }
    }

    // GRUPO VISUAL Y SEMÁNTICO DE AJUSTES RELACIONADOS.
    public record SettingGroup(String name, List<SettingValue> values) {
        public SettingGroup {
            values = List.copyOf(values);
        }
    }

    // AJUSTE INDIVIDUAL CON CLAVE ESTABLE, ETIQUETA ESPAÑOLA, VALOR EFECTIVO Y UNIDAD.
    public record SettingValue(String key, String label, String value, String unit) {}

    // FOTO DEL HISTORIAL DE INCIDENTES Y NOTAS DISPONIBLE AL GENERAR EL REPORTE.
    public record EventHistory(long at, List<EventLog.Entry> entries) {
        public EventHistory {
            entries = List.copyOf(entries);
        }
    }

    // EXTRACTO ACOTADO DEL FICHERO DE LOG ACTIVO: LA RUTA, EL TAMAÑO TOTAL Y EL TROZO FINAL INCLUIDO.
    public record LogExcerpt(long at, String path, long totalBytes, int includedBytes, boolean truncated,
                             String text) {}
}
