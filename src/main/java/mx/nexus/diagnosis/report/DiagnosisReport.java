package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.backend.result.HostEvidence;
import mx.nexus.diagnosis.backend.Topology.Kind;
import mx.nexus.diagnosis.backend.Topology.Layout;
import mx.nexus.diagnosis.backend.Traceroute;

import java.util.List;

// MODELO INMUTABLE DE MEDICIONES: SECCIÓN NULA = SIN MEDIR; SECCIÓN VACÍA = MEDIDA SIN RESULTADOS.
// LOS INSTANTES USAN MILISEGUNDOS DESDE EPOCH; LOS TEXTOS SON ESPAÑOLES Y LOS ESTADOS NOMBRAN VEREDICTOS.
public record DiagnosisReport(ReportMeta meta, Identity identity, MultiWanAnalysis multiWan,
                              LocalConfig localConfig, Ping ping,
                              Trace trace, Bufferbloat bufferbloat, Bandwidth bandwidth, Pmtu pmtu,
                              DualStack dualStack, Hardware hardware, Lan lan, DnsChecks dnsChecks, Dns dns,
                              Interference interference, Topology topology, PortScan portScan,
                              EffectiveSettings settings, EventHistory events, LogExcerpt log) {

    // METADATOS DE GENERACION Y ENTORNO; SIEMPRE PRESENTE (EL REPORTE SIEMPRE TIENE INSTANTE Y EQUIPO).
    public record ReportMeta(long at, String app, String version, String host, String os, String arch, String java) {}

    // IDENTIDAD EXTERNA: ASN E ISP, ASN DE EGRESO, CAPAS DE NAT Y LOS CRITERIOS CGNAT QUE SE CUMPLIERON.
    public record Identity(long at, String publicV4, String publicV6, Integer asn, String isp,
                           String asnPrefix, String asnCountry,
                           Integer egressAsn, String egressIsp, int privateLevels, String localV4,
                           String gatewayV4, boolean cgnat, List<CgnatReason> cgnatReasons) {
        public Identity {
            cgnatReasons = List.copyOf(cgnatReasons);
        }
    }

    // UN CRITERIO CGNAT QUE DISPARO, CON SU CODIGO Y SU TEXTO EN ESPAÑOL DEL MAPEADOR.
    public record CgnatReason(String code, String text) {}

    // EVIDENCIA MULTI-WAN INDEPENDIENTE POR CONEXIÓN LOCAL Y SALIDA PÚBLICA OBSERVADA.
    public record MultiWanAnalysis(long at, List<WanPath> paths) {
        public MultiWanAnalysis {
            paths = List.copyOf(paths);
        }
    }

    // UNA CONEXIÓN CANDIDATA, SU COBERTURA DE SONDEO Y LAS SALIDAS CONFIRMADAS PARA SUS FLUJOS.
    public record WanPath(String interfaceName, String guid, int ifIndex, String localIp, String gateway,
                          int attempted, int answered, int destinations, int confirmed, boolean sufficient,
                          boolean multipleEgress, List<WanExit> exits) {
        public WanPath {
            exits = List.copyOf(exits);
        }
    }

    // UNA IP PÚBLICA OBSERVADA Y EL NÚMERO DE FLUJOS QUE CONSERVARON ESE MAPEO.
    public record WanExit(String localIp, String branchId, String publicIp, String knowledge, String freshness,
                          int flows, long seenAt, long confirmedAt) {}

    // CONFIGURACION LOCAL: ADAPTADOR ACTIVO, PUERTAS DE ENLACE, MTU POR FAMILIA, DNS Y LA TABLA DE RUTAS.
    public record LocalConfig(long at, String primaryAdapter, String gatewayV4, String gatewayV6, int mtuV4,
                              int mtuV6, List<String> dnsServers, boolean defaultRouteConflictV4,
                              List<Adapter> adapters, List<Route> routes) {
        public LocalConfig {
            dnsServers = List.copyOf(dnsServers);
            adapters = List.copyOf(adapters);
            routes = List.copyOf(routes);
        }
    }

    // DIAGNOSTICO DE UN ADAPTADOR: ENLACE, CATEGORIA, MTU/METRICA POR FAMILIA, DIRECCIONES, DNS Y PUERTAS.
    public record Adapter(String friendly, String description, String mac, String category, boolean up,
                          long txSpeed, long rxSpeed, int mtuV4, int mtuV6, int ipv4Metric, int ipv6Metric,
                          String dhcpV4, String dnsSuffix, List<String> ipv4, List<String> ipv6,
                          List<String> dnsV4, List<String> dnsV6, String gatewayV4, String gatewayV6,
                          boolean defaultV4Disabled, boolean defaultV6Disabled) {
        public Adapter {
            ipv4 = List.copyOf(ipv4);
            ipv6 = List.copyOf(ipv6);
            dnsV4 = List.copyOf(dnsV4);
            dnsV6 = List.copyOf(dnsV6);
        }
    }

    // UNA FILA DE LA TABLA DE RUTAS DEL SISTEMA.
    public record Route(String destPrefix, int prefixLen, String nextHop, int ifIndex, long metric,
                        boolean loopback, boolean isDefault) {}

    // ESTADISTICAS DE LATENCIA DE LA VENTANA DE PING, CON EL DESTINO Y LA FAMILIA MEDIDOS.
    public record Ping(long at, String host, String family, int last, int min, int avg, int max, int jitter,
                       int loss, List<Double> series) {
        public Ping {
            series = List.copyOf(series);
        }
    }

    // TRAZA HACIA EL DESTINO: LOS SALTOS QUE RESPONDIERON O NO, CON SU RTT YA FORMATEADO.
    public record Trace(long at, String host, String family, List<TraceHop> hops, List<Traceroute.Leg> legs) {
        public Trace {
            hops = List.copyOf(hops);
            legs = legs == null ? List.of() : List.copyOf(legs);
        }
    }

    // UN SALTO DE LA TRAZA: NUMERO, IP, NOMBRE PTR (VACIO SIN RESOLVER), SI RESPONDIO Y EL RTT COMO TEXTO.
    public record TraceHop(int n, String ip, String host, boolean ok, String ms) {}

    // BUFFERBLOAT: LINEA BASE, HINCHAZON POR FASE, P95 Y LA NOTA WAVEFORM CON SU ESTADO.
    public record Bufferbloat(long at, String grade, String gradeState, int baselineMs, int downBloatMs,
                              int upBloatMs, int p95Down, int p95Up, boolean upPresent) {}

    // ANCHO DE BANDA: VELOCIDADES MEDIDAS (O ESTADO FALLIDO HONESTO), JITTER Y LAS LINEAS DE TASA LEGIBLES.
    public record Bandwidth(long at, String server, String family, boolean ok, String reason, Double dlMbps,
                            Double ulMbps, Double jitterMs, String dlRate, String ulRate) {}

    // PATH MTU: EL VALOR MEDIDO, EL VEREDICTO CON SU TEXTO/ESTADO, LA FIRMA PPPOE Y LAS MTU POR FAMILIA.
    public record Pmtu(long at, String target, int mtu, String verdict, String verdictText, String reason, String state,
                       String pppoeHint, int mtuV4, int mtuV6) {}

    // DOBLE PILA Y HAPPY EYEBALLS: VEREDICTO GRUESO CON SEÑALES, VEREDICTO FINO Y LAS CARRERAS POR ANCLA.
    public record DualStack(long at, String verdict, String verdictText, String state, boolean hasGlobalV6,
                            boolean hasV6Gateway, boolean hasV6Dns, boolean v6Egress, String eyeVerdict,
                            String eyeText, String eyeState, int v4AvgMs, int v6AvgMs, int v4Ok, int v6Ok,
                            int v6Resolved, List<EyeRace> races) {
        public DualStack {
            races = List.copyOf(races);
        }
    }

    // UNA CARRERA DE UN ANCLA CON SU PIERNA IPV4 Y SU PIERNA IPV6.
    public record EyeRace(String host, EyeLeg v4, EyeLeg v6) {}

    // UNA PIERNA HACIA UN ANCLA: CONNECT TCP Y HANDSHAKE TLS, CON SU TEXTO Y ESTADO DEL MAPEADOR.
    public record EyeLeg(boolean resolved, String addr, boolean connected, int connectMs, boolean tls,
                         int tlsMs, boolean tlsStall, String text, String state) {}

    // HARDWARE: SALUD DEL NIC ACTIVO (ANULABLE) Y ESTADO DEL RADIO WI-FI.
    public record Hardware(long at, Nic nic, Wifi wifi) {}

    // SALUD DEL NIC ACTIVO: ENLACE, MEDIO, DRIVER (CON ANTIGUEDAD), PROBLEMA DEL NODO Y CONTADORES/TASAS.
    public record Nic(String description, String friendly, String category, boolean up, long txSpeed, long rxSpeed,
                      int mediaConnectState, String mediaState, String driverProvider, String driverVersion,
                      String driverDate, int driverYear, boolean driverOutdated, String driverState,
                      int problemCode, String problemText, long inErrors, long outErrors, long inDiscards,
                      long outDiscards, long inErrorsPerSec, long outErrorsPerSec, long inDiscardsPerSec,
                      long outDiscardsPerSec, String counterState) {}

    // RADIO WI-FI: CONEXION ACTUAL, OCUPACION ESTIMADA DEL CANAL Y BSSID CONSOLIDADOS ENTRE BANDAS.
    public record Wifi(boolean present, boolean connected, String ssid, String bssid, String phy, int signalPct,
                       long rxKbps, long txKbps, String auth, String cipher, int channel, String band,
                       int contention, String congestionState, List<WifiAp> scan) {
        public Wifi {
            scan = List.copyOf(scan);
        }
    }

    // UN BSSID VISIBLE CONSOLIDADO CON EL PROMEDIO EQUITATIVO DE SUS BANDAS.
    public record WifiAp(List<String> ssids, List<String> bssids, int rssiDbm, List<WifiBand> bands) {
        public WifiAp {
            ssids = List.copyOf(ssids);
            bssids = List.copyOf(bssids);
            bands = List.copyOf(bands);
        }
    }

    // UNA BANDA OBSERVADA PARA UN BSSID, CON SEÑAL PROMEDIO Y CANALES.
    public record WifiBand(String band, int rssiDbm, List<Integer> channels) {
        public WifiBand {
            channels = List.copyOf(channels);
        }
    }

    // ANOMALIAS OBSERVADAS EN LA LAN: RESPONDEDORES DHCP, TRAFICO NON-UNICAST Y CONFLICTOS DE DIRECCIONES.
    public record Lan(long at, String level, List<LanAccess> access, Dhcp dhcp, List<LanTraffic> traffic,
                      String conflictLevel, String conflictReason, List<LanConflict> conflicts) {
        public Lan {
            access = List.copyOf(access);
            traffic = List.copyOf(traffic);
            conflicts = List.copyOf(conflicts);
        }
    }

    // ESTADO DHCP/IPV4 Y ALCANCE DE LA PUERTA DE ENLACE DE UNA INTERFAZ ETHERNET O WI-FI CONECTADA.
    public record LanAccess(int ifIndex, String adapter, String category, boolean primary, boolean dhcpEnabled,
                            String ipv4, String dhcpServer, String gateway, long gatewayCheckedAt,
                            String dhcpLevel, String dhcpReason, String gatewayLevel, String gatewayReason) {}

    // RESULTADO DEL SONDEO DHCP Y SI LOS RESPONDEDORES ANUNCIARON CONFIGURACIONES DE RED DIFERENTES.
    public record Dhcp(long at, boolean attempted, String error, String level, boolean configurationsDiffer,
                       boolean identityConflict, List<DhcpResponder> responders) {
        public Dhcp {
            responders = List.copyOf(responders);
        }
    }

    // UN SERVIDOR QUE RESPONDIO AL DHCPINFORM CON LAS OPCIONES QUE PUEDEN MODIFICAR LA RED.
    public record DhcpResponder(String serverId, String source, String offeredIp, String subnetMask,
                                String gateway, List<String> dns, String domain, String search, String wpad,
                                List<String> routes, long leaseSeconds) {
        public DhcpResponder {
            dns = List.copyOf(dns);
            routes = List.copyOf(routes);
        }
    }

    // PRESION L2, CARGA Y DESCARTES OBSERVADOS POR INTERFAZ DURANTE UNA VENTANA CORTA.
    public record LanTraffic(int ifIndex, String adapter, long sampleMs,
                             long inBps, long outBps, long inPps, long outPps,
                             long inErrorPps, long outErrorPps, long inDiscardPps, long outDiscardPps,
                             long inUnknownPps, double inUtilizationPct, double outUtilizationPct,
                             boolean paused, boolean notAuthenticated, boolean lowPower,
                             long inBroadcastBps, long outBroadcastBps,
                             long inMulticastBps, long outMulticastBps,
                             long inNonUnicastPps, long outNonUnicastPps,
                             double nonUnicastPct, double broadcastPct, double broadcastPartPct,
                             String level, String reason) {}

    // UNA DIRECCION ASOCIADA A DAD DUPLICADO O A MULTIPLES MAC DENTRO DE LA MISMA INTERFAZ.
    public record LanConflict(int ifIndex, String adapter, String ip, List<String> macs, String level,
                              String evidence) {
        public LanConflict {
            macs = List.copyOf(macs);
        }
    }

    // SALUD DNS POR RESOLVER, CON LOS AGREGADOS DEL PEOR CASO Y SI HUBO MANIPULACION.
    public record Dns(long at, String hostname, boolean manipulation, String dohAggregate, String dotAggregate,
                      String dnssecAggregate, String leaksAggregate, List<DnsResolver> resolvers) {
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
    public record DnsMeasurement(long at, String name, String ip, int ok, int total, Double averageMs,
                                 double dnssecMs, boolean ad, boolean dnssecFail) {}

    // SALUD DE UN RESOLVER: SECUESTRO, DIVERGENCIA, DNSSEC, DOT/DOH Y SOMBREADO POR HOSTS, CON SUS ESTADOS.
    public record DnsResolver(long at, String name, String ip, boolean hijack, boolean divergent,
                              boolean dns53Intercepted, boolean dns53Untrusted,
                              boolean dnssecValidates, boolean dnssecEnforces, String dot, String doh,
                              boolean hostsShadowed, String dohState, String dotState, String dnssecState,
                              String leaksState) {}

    // INTERFERENCIA: TLS, RAICES, PROXY/WPAD, SERVICIOS, ETW Y EL DIAGNOSTICO PROFUNDO.
    public record Interference(long at, String tlsOverall, String tlsText,
                               String tlsSeverity, List<String> flaggedHosts, List<TlsChainRow> chains, Roots roots,
                               String proxyState, String proxyText, String wpadState, String wpadText,
                               boolean wpadResolves, String pacProbe, List<Proxy> proxies, String serviceState,
                               String serviceText, List<Service> services, String etwState, String etwText,
                               boolean etwAvailable, String etwReason, Deep deep) {
        public Interference {
            flaggedHosts = List.copyOf(flaggedHosts);
            chains = List.copyOf(chains);
            proxies = List.copyOf(proxies);
            services = List.copyOf(services);
        }
    }

    // RESULTADO POR HOST DE LA INSPECCION TLS: ESTADO CON SU TEXTO, DETALLE Y CAMPOS DE LA CADENA PRESENTADA.
    public record TlsChainRow(String host, String state, String stateText, String detail, String leafSubject,
                              String leafIssuer, String leafIssuerOrg, int chainLen, String topSubject,
                              String topIssuer, String protocol, String cipher, String anchor) {}

    // AUDITORIA DEL ALMACEN DE RAICES: TOTALES, SOSPECHOSAS/INSTALADAS POR EL USUARIO Y EL RESUMEN.
    public record Roots(String overall, String text, int lmTotal, int cuTotal, int userInstalled,
                        int outsideBaseline, int suspicious, int expired, List<RootCert> suspiciousCerts) {
        public Roots {
            suspiciousCerts = List.copyOf(suspiciousCerts);
        }
    }

    // UNA RAIZ SOSPECHOSA LISTADA EN EL REPORTE.
    public record RootCert(String store, String subject, String issuer, String thumbprint, boolean selfSigned,
                           boolean expired) {}

    // UN ORIGEN DE CONFIGURACION DE PROXY (WININET O WINHTTP).
    public record Proxy(String source, boolean enabled, String server, String bypass, String pacUrl,
                        boolean autoDetect) {}

    // ESTADO DE UN SERVICIO DE RED VIGILADO, CON SU ESTADO DEL MAPEADOR.
    public record Service(String name, String display, String stateText, boolean running, boolean stopped,
                          boolean automatic, String state) {}

    // DIAGNÓSTICO PROFUNDO: PUENTE/REENVÍO, MOTOR WFP, FILTROS ALE Y PROVEEDORES, MUESTRA ETW Y EVENTOS.
    // RETRANSMISIONES, RST Y FALLOS DE CONEXIÓN CONSERVAN TEXTO Y ESTADO; SIN MEDIR QUEDAN NEUTROS.
    public record Deep(long at, String state, String text, boolean wfpEngineOpened, int wfpCode,
                       String filtersText, String filtersState, boolean filtersOpened, int filtersTotal,
                       int filtersBlocking, boolean filtersCapped, List<DeepProvider> filterProviders,
                       String etwText, String etwState, boolean etwStarted, boolean etwProviderEnabled,
                       int etwElapsedMs, long etwBuffersWritten, long etwEventsLost, int etwCode,
                       String etwEventsText, String etwEventsState, boolean etwEventsStarted, boolean etwEventsMapped,
                       long etwEventsSeen, long etwRetrans, long etwRstIn, long etwRstOut, long etwConnFail,
                       int etwEventsCode, BridgeRisk bridge) {
        public Deep {
            filterProviders = List.copyOf(filterProviders);
        }
    }

    // UN PROVEEDOR DE FILTROS WFP (FIREWALL/AV/VPN O WINDOWS) Y CUANTOS FILTROS BLOCK POSEE EN LAS CAPAS ALE.
    public record DeepProvider(String name, int blocking) {}

    // AUDITORÍA DE DOBLE ENLACE: CONSERVA CADA SUPERFICIE MEDIDA PARA NO CONFUNDIR AUSENCIA CON FALLO DE LECTURA.
    public record BridgeRisk(String state, String text, String verdict, String reason, boolean ethernetActive,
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

    // TOPOLOGIA: SUBREDES DESCUBIERTAS CON SUS DISPOSITIVOS YA ENRIQUECIDOS (OUI + DNS INVERSO + TIPO).
    public record Topology(long at, List<SubnetNode> subnets) {
        public Topology {
            subnets = List.copyOf(subnets);
        }
    }

    // LA IDENTIDAD Y EL PADRE SON ESTABLES; EL CIDR Y LA ETIQUETA SON DATOS VISIBLES INDEPENDIENTES.
    public record SubnetNode(String id, String parentId, String cidr, String label, String glyph,
                             Kind kind, Layout layout, int order, List<TopologyDevice> devices, String coverage) {
        public SubnetNode {
            devices = List.copyOf(devices);
        }
    }

    // NAME ES EL NOMBRE VISIBLE (ETIQUETA, PTR O IP); HOSTNAME CONSERVA EL NOMBRE ANUNCIADO EN LA LAN.
    // RETIENE EL ESTADO, LAS DIRECCIONES IPV6 Y LA EVIDENCIA DE IDENTIDAD SIN INVENTAR SU PROCEDENCIA.
    public record TopologyDevice(String ip, String mac, boolean router, boolean online, String name,
                                 String kindLabel, String vendor, String v6, String v6Local, String hostname,
                                 HostEvidence evidence) {}

    // RESUMEN COMPLETO DEL ÚLTIMO ESCANEO TCP Y LOS PUERTOS ABIERTOS CONSERVADOS POR LA INTERFAZ.
    public record PortScan(long at, String address, int firstPort, int lastPort, int started, int tested,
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
    public record EventHistory(long at, List<EventEntry> entries) {
        public EventHistory {
            entries = List.copyOf(entries);
        }
    }

    // EVENTO COMPLETO DEL HISTORIAL, INCLUIDOS CORRELACION, DURACION Y ESTADO DE OBSERVACION.
    public record EventEntry(long id, long at, long updatedAt, String state, String title, String detail,
                             boolean active, long incidentId, long durationMs, int symptoms) {}

    // EXTRACTO ACOTADO DEL FICHERO DE LOG ACTIVO: LA RUTA, EL TAMAÑO TOTAL Y EL TROZO FINAL INCLUIDO.
    public record LogExcerpt(long at, String path, long totalBytes, int includedBytes, boolean truncated,
                             String text) {}
}
