package com.nexus.diagnosis.report;

import com.nexus.diagnosis.data.HostEvidence;

import java.util.List;

/**
 * Modelo canonico de un diagnostico con colecciones inmutables: refleja lo que midieron los motores, no la
 * pantalla. Cada seccion es una referencia anulable en su padre; {@code null} significa "no medido" y se omite
 * del JSON, mientras que una seccion medida-pero-vacia aparece con su {@code at} y listas vacias. El primer
 * componente de cada seccion es {@code long at} (epoch-ms) con el instante de medicion. El contenido de texto es
 * en español (es de cara al usuario, como la UI); los identificadores y las claves JSON son en ingles. Los
 * campos de estado ({@code *State}) llevan el nombre del veredicto de los mapeadores GUI-free, no texto de la UI.
 */
public record DiagnosisReport(ReportMeta meta, Identity identity, MultiWanAnalysis multiWan,
                              LocalConfig localConfig, Ping ping,
                              Trace trace, Bufferbloat bufferbloat, Bandwidth bandwidth, Pmtu pmtu,
                              DualStack dualStack, Hardware hardware, Lan lan, DnsChecks dnsChecks, Dns dns,
                              Interference interference, Topology topology, PortScan portScan,
                              EffectiveSettings settings, EventHistory events, LogExcerpt log) {

    /**
     * Metadatos de generacion y entorno; siempre presente (el reporte siempre tiene instante y equipo).
     */
    public record ReportMeta(long at, String app, String version, String host, String os, String arch, String java) {
    }

    /**
     * Identidad externa: ASN e ISP, ASN de egreso, capas de NAT y los criterios CGNAT que se cumplieron.
     */
    public record Identity(long at, String publicV4, String publicV6, Integer asn, String isp,
                           String asnPrefix, String asnCountry,
                           Integer egressAsn, String egressIsp, int privateLevels, String localV4,
                           String gatewayV4, boolean cgnat, List<CgnatReason> cgnatReasons) {
        public Identity {
            cgnatReasons = List.copyOf(cgnatReasons);
        }
    }

    /**
     * Un criterio CGNAT que disparo, con su codigo y su texto en español del mapeador.
     */
    public record CgnatReason(String code, String text) {
    }

    /**
     * Evidencia Multi-WAN independiente por conexión local y salida pública observada.
     */
    public record MultiWanAnalysis(long at, List<WanPath> paths) {
        public MultiWanAnalysis {
            paths = List.copyOf(paths);
        }
    }

    /**
     * Una conexión candidata, su cobertura de sondeo y las salidas confirmadas para sus flujos.
     */
    public record WanPath(String interfaceName, String guid, int ifIndex, String localIp, String gateway,
                          int attempted, int answered, int destinations, int confirmed, boolean sufficient,
                          boolean multipleEgress, List<WanExit> exits) {
        public WanPath {
            exits = List.copyOf(exits);
        }
    }

    /**
     * Una IP pública observada y el número de flujos que conservaron ese mapeo.
     */
    public record WanExit(String publicIp, int flows) {
    }

    /**
     * Configuracion local: adaptador activo, puertas de enlace, MTU por familia, DNS y la tabla de rutas.
     */
    public record LocalConfig(long at, String primaryAdapter, String gatewayV4, String gatewayV6, int mtuV4,
                              int mtuV6, List<String> dnsServers, boolean defaultRouteConflictV4,
                              List<Adapter> adapters, List<Route> routes) {
        public LocalConfig {
            dnsServers = List.copyOf(dnsServers);
            adapters = List.copyOf(adapters);
            routes = List.copyOf(routes);
        }
    }

    /**
     * Diagnostico de un adaptador: enlace, categoria, MTU/metrica por familia, direcciones, DNS y puertas.
     */
    public record Adapter(String friendly, String description, String mac, String category, boolean up,
                          long txSpeed, long rxSpeed, int mtuV4, int mtuV6, int ipv4Metric, int ipv6Metric,
                          String dhcpV4, String dnsSuffix, List<String> ipv4, List<String> ipv6,
                          List<String> dnsV4, List<String> dnsV6, String gatewayV4, String gatewayV6) {
        public Adapter {
            ipv4 = List.copyOf(ipv4);
            ipv6 = List.copyOf(ipv6);
            dnsV4 = List.copyOf(dnsV4);
            dnsV6 = List.copyOf(dnsV6);
        }
    }

    /**
     * Una fila de la tabla de rutas del sistema.
     */
    public record Route(String destPrefix, int prefixLen, String nextHop, int ifIndex, long metric,
                        boolean loopback, boolean isDefault) {
    }

    /**
     * Estadisticas de latencia de la ventana de ping, con el destino y la familia medidos.
     */
    public record Ping(long at, String host, String family, int last, int min, int avg, int max, int jitter,
                       int loss, List<Double> series) {
        public Ping {
            series = List.copyOf(series);
        }
    }

    /**
     * Traza hacia el destino: los saltos que respondieron o no, con su RTT ya formateado.
     */
    public record Trace(long at, String host, String family, List<TraceHop> hops) {
        public Trace {
            hops = List.copyOf(hops);
        }
    }

    /**
     * Un salto de la traza: numero, IP, nombre PTR (vacio sin resolver), si respondio y el RTT como texto.
     */
    public record TraceHop(int n, String ip, String host, boolean ok, String ms) {
    }

    /**
     * Bufferbloat: linea base, hinchazon por fase, p95 y la nota Waveform con su estado.
     */
    public record Bufferbloat(long at, String grade, String gradeState, int baselineMs, int downBloatMs,
                              int upBloatMs, int p95Down, int p95Up, boolean upPresent) {
    }

    /**
     * Ancho de banda: velocidades medidas (o estado fallido honesto), jitter y las lineas de tasa legibles.
     */
    public record Bandwidth(long at, String server, String family, boolean ok, String reason, Double dlMbps,
                            Double ulMbps, Double jitterMs, String dlRate, String ulRate) {
    }

    /**
     * Path MTU: el valor medido, el veredicto con su texto/estado, la firma PPPoE y las MTU por familia.
     */
    public record Pmtu(long at, String target, int mtu, String verdict, String verdictText, String state,
                       String pppoeHint, int mtuV4, int mtuV6) {
    }

    /**
     * Doble pila y Happy Eyeballs: veredicto grueso con señales, veredicto fino y las carreras por ancla.
     */
    public record DualStack(long at, String verdict, String verdictText, String state, boolean hasGlobalV6,
                            boolean hasV6Gateway, boolean hasV6Dns, boolean v6Egress, String eyeVerdict,
                            String eyeText, String eyeState, int v4AvgMs, int v6AvgMs, int v4Ok, int v6Ok,
                            int v6Resolved, List<EyeRace> races) {
        public DualStack {
            races = List.copyOf(races);
        }
    }

    /**
     * Una carrera de un ancla con su pierna IPv4 y su pierna IPv6.
     */
    public record EyeRace(String host, EyeLeg v4, EyeLeg v6) {
    }

    /**
     * Una pierna hacia un ancla: connect TCP y handshake TLS, con su texto y estado del mapeador.
     */
    public record EyeLeg(boolean resolved, String addr, boolean connected, int connectMs, boolean tls,
                         int tlsMs, boolean tlsStall, String text, String state) {
    }

    /**
     * Hardware: salud del NIC activo (anulable) y estado del radio Wi-Fi.
     */
    public record Hardware(long at, Nic nic, Wifi wifi) {
    }

    /**
     * Salud del NIC activo: enlace, medio, driver (con antiguedad), problema del nodo y contadores/tasas.
     */
    public record Nic(String description, String friendly, String category, boolean up, long txSpeed, long rxSpeed,
                      int mediaConnectState, String mediaState, String driverProvider, String driverVersion,
                      String driverDate, int driverYear, boolean driverOutdated, String driverState,
                      int problemCode, String problemText, long inErrors, long outErrors, long inDiscards,
                      long outDiscards, long inErrorsPerSec, long outErrorsPerSec, long inDiscardsPerSec,
                      long outDiscardsPerSec, String counterState) {
    }

    /**
     * Radio Wi-Fi: conexion actual, ocupacion estimada del canal y BSSID consolidados entre bandas.
     */
    public record Wifi(boolean present, boolean connected, String ssid, String bssid, String phy, int signalPct,
                       long rxKbps, long txKbps, String auth, String cipher, int channel, String band,
                       int contention, String congestionState, List<WifiAp> scan) {
        public Wifi {
            scan = List.copyOf(scan);
        }
    }

    /**
     * Un BSSID visible consolidado con el promedio equitativo de sus bandas.
     */
    public record WifiAp(List<String> ssids, List<String> bssids, int rssiDbm, List<WifiBand> bands) {
        public WifiAp {
            ssids = List.copyOf(ssids);
            bssids = List.copyOf(bssids);
            bands = List.copyOf(bands);
        }
    }

    /**
     * Una banda observada para un BSSID, con señal promedio y canales.
     */
    public record WifiBand(String band, int rssiDbm, List<Integer> channels) {
        public WifiBand {
            channels = List.copyOf(channels);
        }
    }

    /**
     * Anomalias observadas en la LAN: respondedores DHCP, trafico non-unicast y conflictos de direcciones.
     */
    public record Lan(long at, String level, List<LanAccess> access, Dhcp dhcp, List<LanTraffic> traffic,
                      String conflictLevel, String conflictReason, List<LanConflict> conflicts) {
        public Lan {
            access = List.copyOf(access);
            traffic = List.copyOf(traffic);
            conflicts = List.copyOf(conflicts);
        }
    }

    /**
     * Estado DHCP/IPv4 y alcance de la puerta de enlace de una interfaz Ethernet o Wi-Fi conectada.
     */
    public record LanAccess(int ifIndex, String adapter, String category, boolean primary, boolean dhcpEnabled,
                            String ipv4, String dhcpServer, String gateway, long gatewayCheckedAt,
                            String dhcpLevel, String dhcpReason, String gatewayLevel, String gatewayReason) {
    }

    /**
     * Resultado del sondeo DHCP y si los respondedores anunciaron configuraciones de red diferentes.
     */
    public record Dhcp(long at, boolean attempted, String error, String level, boolean configurationsDiffer,
                       boolean identityConflict, List<DhcpResponder> responders) {
        public Dhcp {
            responders = List.copyOf(responders);
        }
    }

    /**
     * Un servidor que respondio al DHCPINFORM con las opciones que pueden modificar la red.
     */
    public record DhcpResponder(String serverId, String source, String offeredIp, String subnetMask,
                                String gateway, List<String> dns, String domain, String search, String wpad,
                                List<String> routes, long leaseSeconds) {
        public DhcpResponder {
            dns = List.copyOf(dns);
            routes = List.copyOf(routes);
        }
    }

    /**
     * Presion broadcast, multicast y non-unicast observada por interfaz durante una ventana corta.
     */
    public record LanTraffic(int ifIndex, String adapter, long sampleMs,
                             long inBroadcastBps, long outBroadcastBps,
                             long inMulticastBps, long outMulticastBps,
                             long inNonUnicastPps, long outNonUnicastPps,
                             double nonUnicastPct, double broadcastPct, double broadcastPartPct,
                             String level, String reason) {
    }

    /**
     * Una direccion asociada a DAD duplicado o a multiples MAC dentro de la misma interfaz.
     */
    public record LanConflict(int ifIndex, String adapter, String ip, List<String> macs, String level,
                              String evidence) {
        public LanConflict {
            macs = List.copyOf(macs);
        }
    }

    /**
     * Salud DNS por resolver, con los agregados del peor caso y si hubo manipulacion.
     */
    public record Dns(long at, String hostname, boolean manipulation, String dohAggregate, String dotAggregate,
                      String dnssecAggregate, String leaksAggregate, List<DnsResolver> resolvers) {
        public Dns {
            resolvers = List.copyOf(resolvers);
        }
    }

    /**
     * Última comprobación DNS ordinaria, separada del barrido de seguridad y agrupada por resolver.
     */
    public record DnsChecks(long at, String hostname, List<DnsMeasurement> resolvers) {
        public DnsChecks {
            resolvers = List.copyOf(resolvers);
        }
    }

    /**
     * Contadores y latencias crudas de la comprobación de registros y de su consulta DNSSEC.
     */
    public record DnsMeasurement(long at, String name, String ip, int ok, int total, Double averageMs,
                                 double dnssecMs, boolean ad, boolean dnssecFail) {
    }

    /**
     * Salud de un resolver: secuestro, divergencia, DNSSEC, DoT/DoH y sombreado por hosts, con sus estados.
     */
    public record DnsResolver(long at, String name, String ip, boolean hijack, boolean divergent,
                              boolean dns53Intercepted, boolean dns53Untrusted,
                              boolean dnssecValidates, boolean dnssecEnforces, String dot, String doh,
                              boolean hostsShadowed, String dohState, String dotState, String dnssecState,
                              String leaksState) {
    }

    /**
     * Interferencia: TLS, raices, proxy/WPAD, servicios, ETW y el diagnostico profundo.
     */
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

    /**
     * Resultado por host de la inspeccion TLS: estado con su texto, detalle y campos de la cadena presentada.
     */
    public record TlsChainRow(String host, String state, String stateText, String detail, String leafSubject,
                              String leafIssuer, String leafIssuerOrg, int chainLen, String topSubject,
                              String topIssuer, String protocol, String cipher, String anchor) {
    }

    /**
     * Auditoria del almacen de raices: totales, sospechosas/instaladas por el usuario y el resumen.
     */
    public record Roots(String overall, String text, int lmTotal, int cuTotal, int userInstalled,
                        int outsideBaseline, int suspicious, int expired, List<RootCert> suspiciousCerts) {
        public Roots {
            suspiciousCerts = List.copyOf(suspiciousCerts);
        }
    }

    /**
     * Una raiz sospechosa listada en el reporte.
     */
    public record RootCert(String store, String subject, String issuer, String thumbprint, boolean selfSigned,
                           boolean expired) {
    }

    /**
     * Un origen de configuracion de proxy (WinINET o WinHTTP).
     */
    public record Proxy(String source, boolean enabled, String server, String bypass, String pacUrl,
                        boolean autoDetect) {
    }

    /**
     * Estado de un servicio de red vigilado, con su estado del mapeador.
     */
    public record Service(String name, String display, String stateText, boolean running, boolean stopped,
                          boolean automatic, String state) {
    }

    /**
     * Diagnostico profundo: el estado y texto del motor WFP, mas los hechos ricos del conjunto cerrado —el resumen
     * de filtros de las capas ALE (totales, BLOCK, proveedores), la muestra ETW acotada (sesion, contadores) y el
     * resumen del consumidor por evento (retransmisiones, RST entrante/saliente, fallos de conexion)— con su texto
     * y estado de mapeador. Los campos ricos quedan neutros cuando no se midieron.
     */
    public record Deep(long at, String state, String text, boolean wfpEngineOpened, int wfpCode,
                       String filtersText, String filtersState, boolean filtersOpened, int filtersTotal,
                       int filtersBlocking, boolean filtersCapped, List<DeepProvider> filterProviders,
                       String etwText, String etwState, boolean etwStarted, boolean etwProviderEnabled,
                       int etwElapsedMs, long etwBuffersWritten, long etwEventsLost, int etwCode,
                       String etwEventsText, String etwEventsState, boolean etwEventsStarted, boolean etwEventsMapped,
                       long etwEventsSeen, long etwRetrans, long etwRstIn, long etwRstOut, long etwConnFail,
                       int etwEventsCode) {
        public Deep {
            filterProviders = List.copyOf(filterProviders);
        }
    }

    /**
     * Un proveedor de filtros WFP (firewall/AV/VPN o Windows) y cuantos filtros BLOCK posee en las capas ALE.
     */
    public record DeepProvider(String name, int blocking) {
    }

    /**
     * Topologia: subredes descubiertas con sus dispositivos ya enriquecidos (OUI + DNS inverso + tipo).
     */
    public record Topology(long at, List<SubnetNode> subnets) {
        public Topology {
            subnets = List.copyOf(subnets);
        }
    }

    /**
     * Una subred del mapa: CIDR o etiqueta, icono y sus dispositivos.
     */
    public record SubnetNode(String cidr, String label, String glyph, List<TopologyDevice> devices, String coverage) {
        public SubnetNode {
            devices = List.copyOf(devices);
        }
    }

    /**
     * Un dispositivo con su enriquecimiento, estado, IPv6 observada o verificada y evidencia de identidad.
     * {@code name} es el PTR y {@code hostname} el nombre anunciado en la LAN; son anulables si faltan.
     */
    public record TopologyDevice(String ip, String mac, boolean router, boolean online, String name,
                                 String kindLabel, String vendor, String v6, String v6Local, String hostname,
                                 HostEvidence evidence) {
    }

    /**
     * Resumen completo del último escaneo TCP y los puertos abiertos conservados por la interfaz.
     */
    public record PortScan(long at, String address, int firstPort, int lastPort, int started, int tested,
                           int open, int closed, int errors, boolean cancelled, List<Integer> openPorts) {
        public PortScan {
            openPorts = List.copyOf(openPorts);
        }
    }

    /**
     * Foto agrupada de los ajustes efectivos usados por las sondas al generar el reporte.
     */
    public record EffectiveSettings(long at, List<SettingGroup> groups) {
        public EffectiveSettings {
            groups = List.copyOf(groups);
        }
    }

    /**
     * Grupo visual y semántico de ajustes relacionados.
     */
    public record SettingGroup(String name, List<SettingValue> values) {
        public SettingGroup {
            values = List.copyOf(values);
        }
    }

    /**
     * Ajuste individual con clave estable, etiqueta española, valor efectivo y unidad.
     */
    public record SettingValue(String key, String label, String value, String unit) {
    }

    /**
     * Foto del historial de incidentes y notas disponible al generar el reporte.
     */
    public record EventHistory(long at, List<EventEntry> entries) {
        public EventHistory {
            entries = List.copyOf(entries);
        }
    }

    /**
     * Evento completo del historial, incluidos correlacion, duracion y estado de observacion.
     */
    public record EventEntry(long id, long at, long updatedAt, String state, String title, String detail,
                             boolean active, long incidentId, long durationMs, int symptoms) {
    }

    /**
     * Extracto acotado del fichero de log activo: la ruta, el tamaño total y el trozo final incluido.
     */
    public record LogExcerpt(long at, String path, long totalBytes, int includedBytes, boolean truncated,
                             String text) {
    }
}
