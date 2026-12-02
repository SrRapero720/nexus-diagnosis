package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.support.BoundedCache;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import mx.nexus.diagnosis.nativebridge.Wifi;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;
import org.xbill.DNS.ReverseMap;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.LAN;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

/** Hechos del equipo sin privilegios: nombre, salud del NIC activo, radio Wi-Fi y nombres PTR, sin lanzar procesos. */
public final class SystemInfo {
    private static final Marker IT = MarkerManager.getMarker(SystemInfo.class.getSimpleName());

    private SystemInfo() {}

    /**
     * Salud de un adaptador: sus contadores de GetIfTable2, su controlador y las tasas de error y descarte por segundo
     * medidas entre dos lecturas de contadores.
     *
     * @param nic el adaptador
     * @param stats contadores acumulados; null si Windows no los entregó
     * @param device controlador y estado del dispositivo; null si no se encontró
     * @param inErrorsPerSec errores de entrada por segundo; -1 si no se muestreó
     * @param outErrorsPerSec errores de salida por segundo; -1 si no se muestreó
     * @param inDiscardsPerSec descartes de entrada por segundo; -1 si no se muestreó
     * @param outDiscardsPerSec descartes de salida por segundo; -1 si no se muestreó
     */
    public record NicHealth(Adapter nic, Iphlp.IfStats stats, NicHardware.NicDevice device,
                            long inErrorsPerSec, long outErrorsPerSec, long inDiscardsPerSec, long outDiscardsPerSec) {}

    // FOTO DE HARDWARE: SALUD DEL NIC ACTIVO Y ESTADO DEL RADIO WI-FI.
    public record Hardware(NicHealth primary, WifiState wifi) {}

    // NOMBRE DEL EQUIPO; VACIO SI WINDOWS NO LO ENTREGA. getLocalHost PUEDE CONSULTAR DNS O NETBIOS SIN PLAZO: CORRE EN
    // LA VISTA DNS ACOTADA Y AQUI SOLO SE ESPERA SU PLAZO
    public static String hostName() {
        try {
            return DnsCheck.await(DnsCheck.lookup(() -> InetAddress.getLocalHost().getHostName()), TIMEOUTS.dnsMs);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(IT, "hostname lookup failed", e);
            return "";
        }
    }

    /**
     * Devuelve la foto de hardware bajo demanda (MCP): NIC activo y radio Wi-Fi, con las dos lecturas de contadores separadas por la pausa configurada.
     * El diagnóstico continuo toma las dos lecturas con un temporizador y llama a {@code health}.
     */
    public static Hardware hardware() {
        Adapter primary = AdapterFacts.capture().primary();
        WifiState wifi = Wifi.capture();
        if (primary == null) return new Hardware(null, wifi);
        List<NicHardware.NicDevice> devices = NicHardware.devices();
        List<Iphlp.IfStats> before = Iphlp.ifStats();
        long started = System.nanoTime();
        try {
            Thread.sleep(LAN.nicSampleMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return new Hardware(health(primary, devices, before, Iphlp.ifStats(), (System.nanoTime() - started) / 1_000_000L), wifi);
    }

    /**
     * Salud del adaptador a partir de dos lecturas de contadores tomadas con {@code elapsedMs} de separación; su driver
     * se busca en el inventario {@code devices} ya leído.
     *
     * @return la salud con sus tasas por segundo; null si no hay adaptador
     */
    public static NicHealth health(Adapter primary, List<NicHardware.NicDevice> devices, List<Iphlp.IfStats> before,
                                   List<Iphlp.IfStats> after, long elapsedMs) {
        if (primary == null) return null;
        // CORRELACION POR DESCRIPCION NDIS (COMUN A GetAdaptersAddresses Y GetIfTable2); DRIVER POR NOMBRE DE DISPOSITIVO
        String desc = primary.description();
        Iphlp.IfStats s0 = statsFor(before, desc), s1 = statsFor(after, desc);
        long elapsed = Math.max(1, elapsedMs);
        Iphlp.IfStats stats = s1 != null ? s1 : s0;
        // DELTA POR SEGUNDO ENTRE AMBAS LECTURAS; LOS CONTADORES SON MONOTONOS, ASI QUE EL DELTA NUNCA ES NEGATIVO
        long inErr = perSec(s0, s1, true, true, elapsed), outErr = perSec(s0, s1, false, true, elapsed);
        long inDisc = perSec(s0, s1, true, false, elapsed), outDisc = perSec(s0, s1, false, false, elapsed);
        return new NicHealth(primary, stats, NicHardware.forName(desc, devices), inErr, outErr, inDisc, outDisc);
    }

    // FILA GetIfTable2 CUYA DESCRIPCION NDIS COINCIDE CON LA DEL NIC (CLAVE DE CORRELACION), O null
    private static Iphlp.IfStats statsFor(List<Iphlp.IfStats> stats, String desc) {
        if (desc == null || desc.isBlank()) return null;
        for (Iphlp.IfStats s: stats) if (desc.equalsIgnoreCase(s.description())) return s;
        return null;
    }

    // TASA POR SEGUNDO DE UN CONTADOR ENTRE DOS MUESTRAS: in/out (inbound) Y error/discard (errors), -1 SI FALTAN
    private static long perSec(Iphlp.IfStats a, Iphlp.IfStats b, boolean inbound, boolean errors, long elapsedMs) {
        if (a == null || b == null) return -1;
        long v0 = errors ? (inbound ? a.inErrors() : a.outErrors()) : (inbound ? a.inDiscards() : a.outDiscards());
        long v1 = errors ? (inbound ? b.inErrors() : b.outErrors()) : (inbound ? b.inDiscards() : b.outDiscards());
        long delta = v1 - v0;
        return delta <= 0 ? 0 : delta * 1000 / elapsedMs;
    }

    // CACHE DE PTR: EL BARRIDO REPITE LAS MISMAS IP CADA 60 s Y CADA FALLO CUESTA EL TIMEOUT COMPLETO DEL RESOLVER.
    // SE CACHEAN TAMBIEN LOS NEGATIVOS (LA MAYORIA EN UNA LAN) CON UN TTL MAS CORTO Y UN TOPE DURO DE ENTRADAS
    private static final long PTR_TTL_MS = 30 * 60_000L, PTR_MISS_TTL_MS = 30_000L;
    private static final BoundedCache<String, String[]> PTR_CACHE = new BoundedCache<>(1024);

    /** Vacía la caché de nombres PTR. */
    public static void invalidateNames() {
        PTR_CACHE.clear();
    }

    /**
     * Devuelve el nombre del host por DNS inverso (PTR), o null si no resuelve, cacheado con TTL porque el barrido reconsulta las mismas IP cada minuto.
     * Puede bloquear en un fallo de caché, llamar fuera del hilo de JavaFX.
     */
    public static String reverseName(String ip) {
        Ip address = Ip.parse(ip);
        if (address == null) return null;
        int timeout = TIMEOUTS.dnsMs;
        String selection = Diagnostics.selectedGuid();
        String key = selection + '|' + address.unzoned();
        String[] hit = PTR_CACHE.get(key);
        long now = System.currentTimeMillis();
        if (hit != null && now < Long.parseLong(hit[1])) return hit[0];
        String host = null;
        // WINDOWS PUEDE IGNORAR LA INTERRUPCION DNS: LA CONSULTA CORRE EN LA VISTA DNS ACOTADA Y AQUI SOLO SE ESPERA SU PLAZO
        Future<String> query;
        try {
            query = DnsCheck.lookup(() -> {
                if (!selection.isBlank()) {
                    // EL PTR DE a.b.c.d SE PREGUNTA COMO d.c.b.a.in-addr.arpa (IPV6: NIBBLES EN ip6.arpa)
                    Adapter nic = Diagnostics.selected(AdapterFacts.capture(), selection);
                    String reverse = ReverseMap.fromAddress(address.unzoned().inet()).toString();
                    List<Ip> resolvers = new ArrayList<>(nic.dnsV4());
                    resolvers.addAll(nic.dnsV6());
                    for (Ip resolver: resolvers) {
                        DnsCheck.Result result = DnsCheck.query(resolver, reverse, "PTR", timeout);
                        if (!result.answers().isEmpty()) return result.answers().getFirst().replaceFirst("\\.$", "");
                    }
                    return null;
                }
                return address.inet().getCanonicalHostName();
            });
        } catch (RejectedExecutionException closed) { return null; }
        try {
            String r = DnsCheck.await(query, timeout);
            if (r == null) return null;
            if (!r.equals(address.inet().getHostAddress())) host = r;
        } catch (IOException e) {
            LOGGER.debug(IT, "reverse DNS failed for {}", ip, e);
        }
        if (Thread.currentThread().isInterrupted() || !selection.equals(Diagnostics.selectedGuid())) return null;
        PTR_CACHE.put(key, new String[]{host, Long.toString(now + (host != null ? PTR_TTL_MS : PTR_MISS_TTL_MS))});
        return host;
    }
}
