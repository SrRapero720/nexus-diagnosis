package com.nexus.diagnosis.net;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.WifiState;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import com.nexus.diagnosis.win.Iphlp;
import com.nexus.diagnosis.win.NicHardware;
import com.nexus.diagnosis.win.Wifi;

/**
 * Hechos de red del equipo sin privilegios: IPs locales via NetworkInterface, y puerta de enlace, servidores
 * DNS y vecinos ARP/NDP directamente de iphlpapi ({@link Iphlp}), sin lanzar procesos. La identidad publica
 * (IP/ISP/ASN) vive aparte en {@link IdentityProbe} (DNS + Cymru + RDAP).
 */
public final class SystemInfo {
    private static final Marker IT = MarkerManager.getMarker(SystemInfo.class.getSimpleName());
    private static final int IF_TYPE_LOOPBACK = 24;
    private static final int DNS_FLAT_CAP = 6;
    // VENTANA DE MUESTREO DE LA TASA DE ERRORES/DESCARTES: DOS LECTURAS DE CONTADORES SEPARADAS POR ESTA PAUSA
    private static final long ERROR_SAMPLE_MS = 1000;

    private SystemInfo() {}

    public record Facts(String hostName, String localV4, String localV6, String gatewayV4, String gatewayV6,
                        List<String> dnsServers, List<DnsSource> dnsSources, String delegatedPrefixV6) {}

    /** Servidores DNS de un adaptador separados por familia, para el apilado vertical de la UI. */
    public record DnsSource(String adapter, List<String> v4, List<String> v6) {}

    public record Device(String ip, String mac) {}

    /**
     * Salud de hardware de un NIC: sus hechos de adaptador, los contadores de GetIfTable2, los metadatos de
     * hardware/driver y las tasas de error y descarte por segundo medidas entre dos lecturas de contadores.
     */
    public record NicHealth(AdapterFacts.Nic nic, Iphlp.IfStats stats, NicHardware.NicDevice device,
                            long inErrorsPerSec, long outErrorsPerSec, long inDiscardsPerSec, long outDiscardsPerSec) {}

    /** Foto de hardware: salud del NIC activo y estado del radio Wi-Fi. */
    public record Hardware(NicHealth primary, WifiState wifi) {}

    // IPs LOCALES (NetworkInterface) + GATEWAY/DNS (iphlpapi): RAPIDO Y OFFLINE-SAFE, SIN PROCESOS
    public static Facts facts() {
        String host = "";
        try {
            host = InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            LOGGER.debug(IT, "hostname lookup failed", e);
        }

        String v4 = "", v6 = "";
        try {
            for (NetworkInterface ni: Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback() || ni.isVirtual()) continue;
                String cand4 = null, global6 = null, link6 = null;
                for (InterfaceAddress ia: ni.getInterfaceAddresses()) {
                    InetAddress a = ia.getAddress();
                    if (a instanceof Inet4Address && a.isSiteLocalAddress()) {
                        cand4 = a.getHostAddress();
                    } else if (a instanceof Inet6Address) {
                        String s = IpTools.stripZone(a.getHostAddress());
                        if (a.isLinkLocalAddress()) link6 = s;
                        else if (!a.isLoopbackAddress()) global6 = s;
                    }
                }
                if (cand4 != null) {
                    v4 = cand4;
                    v6 = global6 != null ? global6 : (link6 != null ? link6 : "");
                    break;
                }
            }
        } catch (Exception e) {
            LOGGER.debug(IT, "interface enumeration failed", e);
        }

        // PUERTA DE ENLACE Y DNS DEL ADAPTADOR ACTIVO SEGUN iphlpapi (SUSTITUYE A route print / ipconfig)
        List<IphlpAdapter> adapters = Iphlp.adapters();
        IphlpAdapter primary = primary(adapters);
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
        return new Facts(host, v4, v6, gwV4, gwV6, flat, sources, pd);
    }

    // DIAGNOSTICO POR ADAPTADOR (ENLACE, MTU/METRICA POR FAMILIA, RUTAS, PREFIJOS) SIN CABLEAR UI TODAVIA
    public static AdapterFacts.Snapshot adapterFacts() {
        return AdapterFacts.capture();
    }

    // FOTO DE HARDWARE: NIC ACTIVO (HECHOS + CONTADORES + DRIVER + TASA DE ERRORES) Y RADIO WIFI.
    // MUESTREA LOS CONTADORES DOS VECES CON UNA PAUSA DE ~1s: DEBE LLAMARSE FUERA DEL HILO DE JAVAFX
    public static Hardware hardware() {
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        WifiState wifi = Wifi.capture();
        if (primary == null) return new Hardware(null, wifi);

        // CORRELACION POR DESCRIPCION NDIS (COMUN A GetAdaptersAddresses Y GetIfTable2); DRIVER POR NOMBRE DE DISPOSITIVO
        String desc = primary.description();
        Iphlp.IfStats s0 = statsFor(Iphlp.ifStats(), desc);
        try {
            Thread.sleep(ERROR_SAMPLE_MS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        Iphlp.IfStats s1 = statsFor(Iphlp.ifStats(), desc);
        Iphlp.IfStats stats = s1 != null ? s1 : s0;
        // DELTA POR SEGUNDO ENTRE AMBAS LECTURAS; LOS CONTADORES SON MONOTONOS, ASI QUE EL DELTA NUNCA ES NEGATIVO
        long inErr = perSec(s0, s1, true, true), outErr = perSec(s0, s1, false, true);
        long inDisc = perSec(s0, s1, true, false), outDisc = perSec(s0, s1, false, false);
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
    private static long perSec(Iphlp.IfStats a, Iphlp.IfStats b, boolean inbound, boolean errors) {
        if (a == null || b == null) return 0;
        long v0 = errors ? (inbound ? a.inErrors() : a.outErrors()) : (inbound ? a.inDiscards() : a.outDiscards());
        long v1 = errors ? (inbound ? b.inErrors() : b.outErrors()) : (inbound ? b.inDiscards() : b.outDiscards());
        long delta = v1 - v0;
        return delta <= 0 ? 0 : delta * 1000 / ERROR_SAMPLE_MS;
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
    private static final long PTR_TTL_MS = 30 * 60_000L, PTR_MISS_TTL_MS = 10 * 60_000L;
    private static final int PTR_CACHE_MAX = 1024;
    private static final Map<String, String[]> PTR_CACHE = new ConcurrentHashMap<>();

    /**
     * Nombre del host por DNS inverso (PTR), o null si no resuelve. Cacheado con TTL porque el barrido reconsulta
     * las mismas IP cada minuto. Puede bloquear en un fallo de cache: llamar fuera del hilo de JavaFX.
     */
    public static String reverseName(String ip) {
        String[] hit = PTR_CACHE.get(ip);
        long now = System.currentTimeMillis();
        if (hit != null && now < Long.parseLong(hit[1])) return hit[0];
        String host = null;
        try {
            String r = InetAddress.getByName(ip).getCanonicalHostName();
            if (r != null && !r.equals(ip)) host = r;
        } catch (Exception e) {
            LOGGER.debug(IT, "reverse DNS failed for {}", ip, e);
        }
        // TOPE DURO: EN UNA RED GRANDE ESTO CRECERIA SIN FRENO; SE VACIA ENTERO ANTES QUE ARRASTRAR UNA FUGA
        if (PTR_CACHE.size() >= PTR_CACHE_MAX) PTR_CACHE.clear();
        PTR_CACHE.put(ip, new String[]{host, Long.toString(now + (host != null ? PTR_TTL_MS : PTR_MISS_TTL_MS))});
        return host;
    }

    // ===================== HELPERS =====================

    // ADAPTADOR ACTIVO: UP, NO LOOPBACK, CON PUERTA DE ENLACE v4 Y UNA IP; SI NINGUNO, EL PRIMERO CON IP
    private static IphlpAdapter primary(List<IphlpAdapter> adapters) {
        IphlpAdapter fallback = null;
        for (IphlpAdapter a: adapters) {
            if (!a.up() || a.ifType() == IF_TYPE_LOOPBACK) continue;
            boolean hasIp = !a.unicastV4().isEmpty();
            if (hasIp && a.gatewayV4() != null && !a.gatewayV4().isBlank()) return a;
            if (fallback == null && hasIp) fallback = a;
        }
        return fallback;
    }

    private static IphlpAdapter firstWithDns(List<IphlpAdapter> adapters) {
        for (IphlpAdapter a: adapters) {
            if (a.up() && (!a.dnsV4().isEmpty() || !a.dnsV6().isEmpty())) return a;
        }
        return null;
    }
}
