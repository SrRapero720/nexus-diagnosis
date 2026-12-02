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
import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.FingerprintResult;
import mx.nexus.diagnosis.data.LinkReport;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.SipAlgResult;
import mx.nexus.diagnosis.data.TcpReport;
import mx.nexus.diagnosis.data.Tr064Result;
import mx.nexus.diagnosis.data.UpnpResult;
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

/** Modelo inmutable de mediciones, con sección nula si no se midió y vacía si no hubo resultados. */
public record DiagnosisReport(ReportMeta meta, Identity identity, WanAnalysis wans,
                              LocalConfig localConfig, Ping ping,
                              Trace trace, Bufferbloat bufferbloat, Bandwidth bandwidth, Pmtu pmtu,
                              DualStack dualStack, TcpReport tcp, Hardware hardware, LinkReport link, Lan lan,
                              Router router, Nat nat, DnsChecks dnsChecks, Dns dns,
                              Interference interference, WindowsLog windowsLog, Topology topology, PortScan portScan,
                              EffectiveSettings settings, EventHistory events, LogExcerpt log) {

    /** Metadatos de generación y entorno del reporte. */
    public record ReportMeta(long at, String app, String version, String host, String os, String arch, String java) {}

    /** Identidad con la pública, la cadena ascendente de la traza (nula si no se midió), la IP local y el gateway, y el veredicto CGNAT con los criterios que se cumplieron. */
    public record Identity(long at, PublicIdentity external, TopologyUpstream upstream, Ip localV4, Ip gatewayV4,
                           boolean cgnat, List<CgnatReason> cgnatReasons) {
        /** Valida y vuelve inmutables las listas. */
        public Identity {
            cgnatReasons = List.copyOf(cgnatReasons);
        }
    }

    /** Criterio CGNAT que se cumplió, con su código y su texto en español. */
    public record CgnatReason(String code, String text) {}

    /** Conexiones con sus WAN validadas (ruta privada a IP pública) tal como las publica la foto canónica. */
    public record WanAnalysis(long at, List<WanPath> paths) {
        /** Valida y vuelve inmutables las listas. */
        public WanAnalysis {
            paths = List.copyOf(paths);
        }
    }

    /** Configuración local con los adaptadores y si hay rutas IPv4 en conflicto. */
    public record LocalConfig(long at, Adapter.Snapshot adapters, boolean defaultRouteConflictV4) {}

    /** Estadísticas de latencia de la ventana de ping, con el destino y la familia medidos. */
    public record Ping(long at, String host, String family, int last, int min, int avg, int max, int jitter,
                       int loss, List<Double> series) {
        /** Valida y vuelve inmutables las listas. */
        public Ping {
            series = List.copyOf(series);
        }
    }

    /** Traza hacia el destino con sus saltos y tramos. */
    public record Trace(long at, String host, String family, List<Hop> hops, List<Traceroute.Leg> legs) {
        /** Valida y vuelve inmutables las listas. */
        public Trace {
            hops = List.copyOf(hops);
            legs = legs == null ? List.of() : List.copyOf(legs);
        }
    }

    /** Bufferbloat con línea base, hinchazón por fase, p95 y la nota con su estado. */
    public record Bufferbloat(long at, String grade, State gradeState, int baselineMs, int downBloatMs,
                              int upBloatMs, int p95Down, int p95Up, boolean upPresent) {}

    /** Ancho de banda con las velocidades medidas (o el estado fallido), el jitter y las líneas de tasa legibles. */
    public record Bandwidth(long at, String server, String family, boolean ok, String reason, Double dlMbps,
                            Double ulMbps, Double jitterMs, String dlRate, String ulRate) {}

    /** Path MTU con el valor medido, el veredicto con su texto y estado, la firma PPPoE y las MTU por familia. */
    public record Pmtu(long at, String target, int mtu, String verdict, String verdictText, String reason, State state,
                       String pppoeHint, int mtuV4, int mtuV6) {}

    /** Doble pila y Happy Eyeballs con el veredicto grueso y sus señales, el veredicto fino y las carreras por ancla. */
    public record DualStack(long at, String verdict, String verdictText, State state, boolean hasGlobalV6,
                            boolean hasV6Gateway, boolean hasV6Dns, boolean v6Egress, String eyeVerdict,
                            String eyeText, State eyeState, int v4AvgMs, int v6AvgMs, int v4Ok, int v6Ok,
                            int v6Resolved, List<EyeRace> races) {
        public DualStack {
            races = List.copyOf(races);
        }
    }

    /** Carrera de un ancla con el texto y el estado de cada pierna, nulos si la pierna no existe. */
    public record EyeRace(Eyeballs.Race race, String v4Text, State v4State, String v6Text, State v6State) {}

    /** Hardware con la salud del NIC activo (anulable) y el estado del radio Wi-Fi. */
    public record Hardware(long at, Nic nic, Wifi wifi) {}

    /** Salud del NIC activo con los veredictos del mapeador para el medio, el año y la antigüedad del controlador y los contadores de errores. */
    public record Nic(SystemInfo.NicHealth health, State mediaState, int driverYear, State driverState, State counterState) {}

    /** Radio Wi-Fi con su estado medido, la señal actual, la ocupación estimada del canal y los BSSID consolidados entre bandas. */
    public record Wifi(WifiState state, int signalPct, int contention, State congestionState,
                       List<WifiState.AccessPoint> accessPoints) {
        /** Valida y vuelve inmutables las listas. */
        public Wifi {
            accessPoints = List.copyOf(accessPoints);
        }
    }

    /** Anomalías de la LAN con sus niveles y si los respondedores DHCP anunciaron configuraciones distintas. */
    public record Lan(LanAnomalies anomalies, LanAnomalies.Level level, LanAnomalies.Level dhcpLevel,
                      boolean dhcpConfigurationsDiffer) {}

    /** Router de la interfaz de pruebas con su huella, UPnP IGD y TR-064. Un resultado nulo no se midió. */
    public record Router(long at, FingerprintResult fingerprint, UpnpResult upnp, Tr064Result tr064) {}

    /** NAT de la salida (RFC 5780) y SIP ALG medidos en la misma ronda. */
    public record Nat(long at, NatResult nat, SipAlgResult sipAlg) {}

    /** Salud DNS por resolver con los agregados del peor caso y si hubo manipulación. */
    public record Dns(long at, String hostname, boolean manipulation, State dohAggregate, State dotAggregate,
                      State dnssecAggregate, State leaksAggregate, List<DnsResolver> resolvers) {
        public Dns {
            resolvers = List.copyOf(resolvers);
        }
    }

    /** Última comprobación DNS ordinaria agrupada por resolver. */
    public record DnsChecks(long at, String hostname, List<DnsMeasurement> resolvers) {
        /** Valida y vuelve inmutables las listas. */
        public DnsChecks {
            resolvers = List.copyOf(resolvers);
        }
    }

    /** Contadores y latencias crudas de la comprobación de registros y de su consulta DNSSEC. */
    public record DnsMeasurement(long at, String name, Ip ip, int ok, int total, Double averageMs,
                                 double dnssecMs, boolean ad, boolean dnssecFail) {}

    /** Salud medida de un resolver con los estados del mapeador para DoH, DoT, DNSSEC y el canal DNS/53. */
    public record DnsResolver(DnsHealth health, State dohState, State dotState, State dnssecState, State leaksState) {}

    /** Interferencia con TLS, raíces, proxy/WPAD, servicios, ETW y el diagnóstico profundo. */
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

    /** Resultado de la inspección TLS de un host con el texto de su estado. */
    public record TlsChainRow(TlsInspect.Chain chain, String stateText) {}

    /** Auditoría del almacén de raíces con totales, sospechosas, instaladas por el usuario y el resumen. */
    public record Roots(State overall, String text, int lmTotal, int cuTotal, int userInstalled,
                        int outsideBaseline, int suspicious, int expired, List<RootCert> suspiciousCerts) {
        /** Valida y vuelve inmutables las listas. */
        public Roots {
            suspiciousCerts = List.copyOf(suspiciousCerts);
        }
    }

    /** Raíz sospechosa listada en el reporte y si ya estaba caducada. */
    public record RootCert(RootStore.RootCert cert, boolean expired) {}

    /** Servicio de red vigilado con el texto y el estado del mapeador. */
    public record Service(NetServices.Service service, String stateText, State state) {}

    /** Diagnóstico profundo con puente y reenvío, motor WFP, filtros ALE y proveedores, muestra ETW y eventos, donde lo no medido queda neutro. */
    public record Deep(long at, DeepDiagnosis.State state, String text, boolean wfpEngineOpened, int wfpCode,
                       String filtersText, State filtersState, boolean filtersOpened, int filtersTotal,
                       int filtersBlocking, boolean filtersCapped, List<DeepProvider> filterProviders,
                       String etwText, State etwState, boolean etwStarted, boolean etwProviderEnabled,
                       int etwElapsedMs, long etwBuffersWritten, long etwEventsLost, int etwCode,
                       String etwEventsText, State etwEventsState, boolean etwEventsStarted, boolean etwEventsMapped,
                       long etwEventsSeen, long etwRetrans, long etwRstIn, long etwRstOut, long etwConnFail,
                       int etwEventsCode, BridgeRisk bridge) {
        /** Valida y vuelve inmutables las listas. */
        public Deep {
            filterProviders = List.copyOf(filterProviders);
        }
    }

    /** Proveedor de filtros WFP y cuántos filtros de bloqueo tiene en las capas ALE. */
    public record DeepProvider(String name, int blocking) {}

    /** Eventos de red del registro de Windows con veredicto, canales leídos, conteos por categoría y los más recientes acotados. */
    public record WindowsLog(long at, long windowMs, State state, String verdict, List<EventReport.Channel> channels,
                             List<EventReport.Count> counts, List<EventReport.Event> recent) {
        /** Eventos recientes que conserva el reporte, del más nuevo al más viejo. */
        public static final int RECENT = 30;

        /** Valida y vuelve inmutables las listas. */
        public WindowsLog {
            channels = List.copyOf(channels);
            counts = List.copyOf(counts);
            recent = List.copyOf(recent.size() > RECENT ? recent.subList(0, RECENT) : recent);
        }
    }

    /** Auditoría de doble enlace que conserva cada superficie medida. */
    public record BridgeRisk(State state, String text, BridgeAudit.Verdict verdict, String reason, boolean ethernetActive,
                             boolean wifiActive, boolean sameSubnet, boolean bridgeMeasured, boolean bridgePresent,
                             boolean sharingMeasured, boolean sharingEnabled, boolean forwardingMeasured,
                             boolean forwardingEnabled, List<String> ethernet, List<String> wifi, List<String> bridges,
                             List<String> sharedConnections, List<String> forwardingInterfaces) {
        /** Valida y vuelve inmutables las listas. */
        public BridgeRisk {
            ethernet = List.copyOf(ethernet);
            wifi = List.copyOf(wifi);
            bridges = List.copyOf(bridges);
            sharedConnections = List.copyOf(sharedConnections);
            forwardingInterfaces = List.copyOf(forwardingInterfaces);
        }
    }

    /** Topología con los tramos descubiertos y sus dispositivos enriquecidos. */
    public record Topology(long at, List<Segment> subnets) {
        /** Valida y vuelve inmutables las listas. */
        public Topology {
            subnets = List.copyOf(subnets);
        }
    }

    /** Resumen del último escaneo TCP con los puertos abiertos. */
    public record PortScan(long at, Ip address, int firstPort, int lastPort, int started, int tested,
                           int open, int closed, int errors, boolean cancelled, List<Integer> openPorts) {
        /** Valida y vuelve inmutables las listas. */
        public PortScan {
            openPorts = List.copyOf(openPorts);
        }
    }

    /** Foto agrupada de los ajustes efectivos de las sondas. */
    public record EffectiveSettings(long at, List<SettingGroup> groups) {
        /** Valida y vuelve inmutables las listas. */
        public EffectiveSettings {
            groups = List.copyOf(groups);
        }
    }

    /** Grupo de ajustes relacionados. */
    public record SettingGroup(String name, List<SettingValue> values) {
        /** Valida y vuelve inmutables las listas. */
        public SettingGroup {
            values = List.copyOf(values);
        }
    }

    /** Ajuste individual con clave estable, etiqueta, valor efectivo y unidad. */
    public record SettingValue(String key, String label, String value, String unit) {}

    /** Foto del historial de incidentes y notas disponible al generar el reporte. */
    public record EventHistory(long at, List<EventLog.Entry> entries) {
        /** Valida y vuelve inmutables las listas. */
        public EventHistory {
            entries = List.copyOf(entries);
        }
    }

    /** Extracto acotado del log activo con la ruta, el tamaño total y el trozo final incluido. */
    public record LogExcerpt(long at, String path, long totalBytes, int includedBytes, boolean truncated,
                             String text) {}
}
