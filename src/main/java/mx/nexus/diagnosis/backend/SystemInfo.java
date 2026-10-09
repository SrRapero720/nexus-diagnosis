package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.backend.result.IphlpAdapter;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.result.WifiState;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import mx.nexus.diagnosis.nativebridge.Wifi;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.ReverseMap;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.*;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.Timing.DNS_TIMEOUT;
import static mx.nexus.diagnosis.config.Timing.NIC_SAMPLE;

// HECHOS DE RED DEL EQUIPO SIN PRIVILEGIOS: IPS LOCALES VIA NETWORKINTERFACE, Y PUERTA DE
// ENLACE, SERVIDORES DNS Y VECINOS ARP/NDP DIRECTAMENTE DE IPHLPAPI (IPHLP), SIN LANZAR PROCESOS.
public final class SystemInfo {
    private static final Marker IT = MarkerManager.getMarker(SystemInfo.class.getSimpleName());
    private static final int DNS_FLAT_CAP = 6;
    // VENTANA DE MUESTREO DE LA TASA DE ERRORES/DESCARTES: DOS LECTURAS DE CONTADORES SEPARADAS POR ESTA PAUSA

    private SystemInfo() {}

    public record Facts(String hostName, String localV4, String localV6, String localV6Link,
                        String gatewayV4, String gatewayV6,
                        List<String> dnsServers, List<DnsSource> dnsSources, String delegatedPrefixV6,
                        IphlpUnicast localV6Config) {}

    // SERVIDORES DNS DE UN ADAPTADOR SEPARADOS POR FAMILIA, PARA EL APILADO VERTICAL DE LA UI.
    public record DnsSource(String adapter, List<String> v4, List<String> v6) {}

    public record Device(String ip, String mac) {}

    // SALUD DE HARDWARE DE UN NIC: SUS HECHOS DE ADAPTADOR, LOS CONTADORES DE GETIFTABLE2, LOS METADATOS DE
    // HARDWARE/DRIVER Y LAS TASAS DE ERROR Y DESCARTE POR SEGUNDO MEDIDAS ENTRE DOS LECTURAS DE CONTADORES.
    public record NicHealth(AdapterFacts.Nic nic, Iphlp.IfStats stats, NicHardware.NicDevice device,
                            long inErrorsPerSec, long outErrorsPerSec, long inDiscardsPerSec, long outDiscardsPerSec) {}

    // FOTO DE HARDWARE: SALUD DEL NIC ACTIVO Y ESTADO DEL RADIO WI-FI.
    public record Hardware(NicHealth primary, WifiState wifi) {}

    // IPs LOCALES (NetworkInterface) + GATEWAY/DNS (iphlpapi): RAPIDO Y OFFLINE-SAFE, SIN PROCESOS
    public static Facts facts() {
        String host = "";
        try {
            host = InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            LOGGER.debug(IT, "hostname lookup failed", e);
        }

        // IP, PUERTA Y DNS DEL MISMO NIC FISICO ACTIVO SEGUN LA RUTA /0; NO MEZCLA LA PRIMERA INTERFAZ JAVA CON OTRO GATEWAY
        List<IphlpAdapter> adapters = Iphlp.adapters();
        List<IphlpRoute> routes = Iphlp.routes();
        int primaryIndex = AdapterFacts.primaryIfIndex(adapters, routes);
        IphlpAdapter primary = null;
        for (IphlpAdapter adapter: adapters)
            if (adapter.ifIndex() == primaryIndex) {
                primary = adapter;
                break;
            }
        String v4 = "", v6 = "", linkV6 = "";
        IphlpUnicast v6Config = null, linkV6Config = null;
        if (primary != null) {
            for (IphlpUnicast address: primary.unicastV4())
                if (IpTools.isPrivate(address.ip())) {
                    v4 = address.ip();
                    break;
                }
            for (IphlpUnicast address: primary.unicastV6()) {
                if (v6.isBlank() && IpTools.isGlobalV6(address.ip())) {
                    v6 = address.ip();
                    v6Config = address;
                } else if (address.ip().regionMatches(true, 0, "fe80:", 0, 5)) {
                    linkV6 = address.ip();
                    linkV6Config = address;
                }
            }
            if (v6.isBlank()) {
                v6 = linkV6;
                v6Config = linkV6Config;
            }
        }
        String gwV4 = primary == null ? "" : primary.gatewayV4();
        String gwV6 = primary == null ? "" : primary.gatewayV6();
        List<DnsSource> sources = new ArrayList<>();
        for (IphlpAdapter a: adapters) {
            if (a.up() && (!a.dnsV4().isEmpty() || !a.dnsV6().isEmpty())) {
                sources.add(new DnsSource(a.friendly(), a.dnsV4(), a.dnsV6()));
            }
        }
        // VISTA PLANA PARA LOS CONSUMIDORES EXISTENTES: RESOLVERS DEL ADAPTADOR ACTIVO, v4 ANTES QUE v6
        List<String> flat = new ArrayList<>();
        IphlpAdapter dnsOwner = primary != null && (!primary.dnsV4().isEmpty() || !primary.dnsV6().isEmpty())
                ? primary : firstWithDns(adapters);
        if (dnsOwner != null) {
            for (String d: dnsOwner.dnsV4()) if (!flat.contains(d) && flat.size() < DNS_FLAT_CAP) flat.add(d);
            for (String d: dnsOwner.dnsV6()) if (!flat.contains(d) && flat.size() < DNS_FLAT_CAP) flat.add(d);
        }

        // PREFIJO IPv6 DELEGADO POR EL ISP (PD) DEL ADAPTADOR ACTIVO, PARA QUE EL DASHBOARD LO LEA SIN RECALCULAR
        String pd = primary == null ? "" : AdapterFacts.delegatedPrefix(primary.unicastV6());
        return new Facts(host, v4, v6, linkV6, gwV4, gwV6, flat, sources, pd, v6Config);
    }

    // DIAGNOSTICO POR ADAPTADOR (ENLACE, MTU/METRICA POR FAMILIA, RUTAS, PREFIJOS) SIN CABLEAR UI TODAVIA
    public static AdapterFacts.Snapshot adapterFacts() {
        return AdapterFacts.capture();
    }

    // FOTO DE HARDWARE: NIC ACTIVO (HECHOS + CONTADORES + DRIVER + TASA DE ERRORES) Y RADIO WIFI.
    // MUESTREA LOS CONTADORES DOS VECES CON LA PAUSA CONFIGURADA, FUERA DEL HILO DE JAVAFX.
    public static Hardware hardware(Settings config) {
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        WifiState wifi = Wifi.capture();
        if (primary == null) return new Hardware(null, wifi);

        // CORRELACION POR DESCRIPCION NDIS (COMUN A GetAdaptersAddresses Y GetIfTable2); DRIVER POR NOMBRE DE DISPOSITIVO
        String desc = primary.description();
        Iphlp.IfStats s0 = statsFor(Iphlp.ifStats(), desc);
        long started = System.nanoTime();
        try {
            Thread.sleep(config.millis(NIC_SAMPLE));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        Iphlp.IfStats s1 = statsFor(Iphlp.ifStats(), desc);
        long elapsedMs = Math.max(1, (System.nanoTime() - started) / 1_000_000L);
        Iphlp.IfStats stats = s1 != null ? s1 : s0;
        // DELTA POR SEGUNDO ENTRE AMBAS LECTURAS; LOS CONTADORES SON MONOTONOS, ASI QUE EL DELTA NUNCA ES NEGATIVO
        long inErr = perSec(s0, s1, true, true, elapsedMs), outErr = perSec(s0, s1, false, true, elapsedMs);
        long inDisc = perSec(s0, s1, true, false, elapsedMs), outDisc = perSec(s0, s1, false, false, elapsedMs);
        NicHardware.NicDevice device = NicHardware.forName(desc);
        return new Hardware(new NicHealth(primary, stats, device, inErr, outErr, inDisc, outDisc), wifi);
    }

    // FILA GetIfTable2 CUYA DESCRIPCION NDIS COINCIDE CON LA DEL NIC (CLAVE DE CORRELACION), O null
    private static Iphlp.IfStats statsFor(List<Iphlp.IfStats> stats, String desc) {
        if (desc == null || desc.isBlank()) return null;
        for (Iphlp.IfStats s: stats) if (desc.equalsIgnoreCase(s.description())) return s;
        return null;
    }

    // TASA POR SEGUNDO DE UN CONTADOR ENTRE DOS MUESTRAS: in/out (inbound) Y error/discard (errors), 0 SI FALTAN
    private static long perSec(Iphlp.IfStats a, Iphlp.IfStats b, boolean inbound, boolean errors, long elapsedMs) {
        if (a == null || b == null) return 0;
        long v0 = errors ? (inbound ? a.inErrors() : a.outErrors()) : (inbound ? a.inDiscards() : a.outDiscards());
        long v1 = errors ? (inbound ? b.inErrors() : b.outErrors()) : (inbound ? b.inDiscards() : b.outDiscards());
        long delta = v1 - v0;
        return delta <= 0 ? 0 : delta * 1000 / elapsedMs;
    }

    // VECINOS DE LA LAN DESDE LA TABLA ARP/NDP (iphlpapi): IP Y MAC RESUELTAS
    public static List<Device> devices() {
        List<Device> out = new ArrayList<>();
        for (Iphlp.Neighbor n: Iphlp.neighbors()) {
            out.add(new Device(n.ip(), n.mac()));
        }
        return out;
    }

    // TABLA ARP COMO MAPA IP -> MAC (PARA EMPAREJAR CON LOS RESULTADOS DEL BARRIDO PING)
    public static Map<String, String> arpMap() {
        Map<String, String> map = new HashMap<>();
        for (Device d: devices()) map.putIfAbsent(d.ip(), d.mac());
        return map;
    }

    // CACHE DE PTR: EL BARRIDO REPITE LAS MISMAS IP CADA 60 s Y CADA FALLO CUESTA EL TIMEOUT COMPLETO DEL RESOLVER.
    // SE CACHEAN TAMBIEN LOS NEGATIVOS (LA MAYORIA EN UNA LAN) CON UN TTL MAS CORTO Y UN TOPE DURO DE ENTRADAS
    private static final long PTR_TTL_MS = 30 * 60_000L, PTR_MISS_TTL_MS = 30_000L;
    private static final BoundedCache<String, String[]> PTR_CACHE = new BoundedCache<>(1024);

    public static void invalidateNames() {
        PTR_CACHE.clear();
    }

    // NOMBRE DEL HOST POR DNS INVERSO (PTR), O NULL SI NO RESUELVE. CACHEADO CON TTL PORQUE EL BARRIDO
    // RECONSULTA LAS MISMAS IP CADA MINUTO. PUEDE BLOQUEAR EN UN FALLO DE CACHE: LLAMAR FUERA DEL HILO DE JAVAFX.
    public static String reverseName(String ip, Settings config) {
        String selection = Diagnostics.selectedGuid();
        String key = selection + '|' + ip;
        String[] hit = PTR_CACHE.get(key);
        long now = System.currentTimeMillis();
        if (hit != null && now < Long.parseLong(hit[1])) return hit[0];
        String host = null;
        // WINDOWS PUEDE IGNORAR LA INTERRUPCION DNS; SE ACOTAN LAS CONSULTAS NATIVAS QUE SIGUEN PENDIENTES.
        Future<String> query;
        try {
            query = ThreadTool.dns().submit(() -> {
                if (!selection.isBlank()) {
                    AdapterFacts.Nic nic = Diagnostics.selected(AdapterFacts.capture(), selection);
                    String reverse = ReverseMap.fromAddress(InetAddress.ofLiteral(IpTools.stripZone(ip))).toString();
                    List<String> resolvers = new ArrayList<>(nic.dnsV4());
                    resolvers.addAll(nic.dnsV6());
                    for (String resolver: resolvers) {
                        DnsCheck.Result result = DnsCheck.query(resolver, reverse, "PTR", config.timing(DNS_TIMEOUT));
                        if (!result.answers().isEmpty()) return result.answers().getFirst().replaceFirst("\\.$", "");
                    }
                    return null;
                }
                return InetAddress.getByName(ip).getCanonicalHostName();
            });
        } catch (RejectedExecutionException busy) { return null; }
        try {
            String r = query.get(config.millis(DNS_TIMEOUT), TimeUnit.MILLISECONDS);
            if (r == null) return null;
            if (r != null && !r.equals(ip)) host = r;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            LOGGER.debug(IT, "reverse DNS failed for {}", ip, e);
        } finally {
            query.cancel(true);
        }
        if (Thread.currentThread().isInterrupted() || !selection.equals(Diagnostics.selectedGuid())) return null;
        PTR_CACHE.put(key, new String[]{host, Long.toString(now + (host != null ? PTR_TTL_MS : PTR_MISS_TTL_MS))});
        return host;
    }

    // ===================== HELPERS =====================

    private static IphlpAdapter firstWithDns(List<IphlpAdapter> adapters) {
        for (IphlpAdapter a: adapters) {
            if (a.up() && (!a.dnsV4().isEmpty() || !a.dnsV6().isEmpty())) return a;
        }
        return null;
    }
}
