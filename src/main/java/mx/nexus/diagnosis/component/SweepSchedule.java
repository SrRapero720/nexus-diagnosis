package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Ritmo del barrido de dispositivos locales por ventana. Los equipos conocidos y las pistas (gateway, vecinos ARP y
 * anuncios mDNS o SSDP) se sondean en cada ronda. Las direcciones mudas se sondean con un cupo por segundo y una espera
 * que se duplica en cada fallo, porque cada eco a una dirección sin resolver hace que Windows difunda ARP (hasta tres
 * tramas por dirección y ronda).
 */
public final class SweepSchedule {
    // DIRECCIONES MUDAS POR SEGUNDO: RAPIDO HASTA SONDEAR TODA LA VENTANA UNA VEZ, LUEGO UNA (HASTA 3 ARP/S)
    static final double FIRST_PASS_PER_SEC = 4, STEADY_PER_SEC = 1;
    // SEGUNDOS DE CUPO QUE SE ACUMULAN: UNA PAUSA LARGA ENTRE RONDAS NUNCA SE CONVIERTE EN UNA RAFAGA
    static final double BURST_SEC = 5;
    // ESPERA DE UNA DIRECCION MUDA: EMPIEZA EN UN MINUTO Y SE DUPLICA HASTA DIEZ
    static final long FIRST_RETRY_MS = 60_000L, MAX_RETRY_MS = 600_000L;
    // RONDAS SEGUIDAS SIN RESPUESTA QUE DEVUELVEN UN EQUIPO CONOCIDO AL RITMO DE LAS MUDAS (LAS MISMAS QUE DeviceInventory)
    static final int KNOWN_MISSES = 3;

    private final Map<String, Window> windows = new HashMap<>();
    private String context = "";

    // OTRA RED (AdapterFacts.context) INVALIDA LO APRENDIDO: LAS MUDAS DE LA RED ANTERIOR NO ESPERAN EN LA NUEVA
    synchronized void context(final String context) {
        if (this.context.equals(context)) return;
        this.context = context;
        this.windows.clear();
    }

    // DIRECCIONES DE LA RONDA: CONOCIDAS Y PISTAS SIEMPRE, MUDAS VENCIDAS HASTA AGOTAR EL CUPO (LA MAS ATRASADA PRIMERO)
    synchronized Round plan(final String id, final List<Ip> addresses, final Set<Ip> hints, final long now) {
        final Window window = this.windows.computeIfAbsent(id, ignored -> new Window(now));
        final double rate = window.entries.keySet().containsAll(addresses) ? STEADY_PER_SEC : FIRST_PASS_PER_SEC;
        window.tokens = Math.min(rate * BURST_SEC, window.tokens + rate * Math.max(0, now - window.planned) / 1_000.0);
        window.planned = now;
        final List<Ip> known = new ArrayList<>(), silent = new ArrayList<>();
        for (final Ip ip: addresses) {
            final Entry entry = window.entries.get(ip);
            if (entry != null && entry.known || hints.contains(ip)) known.add(ip);
            else if (entry == null || entry.due <= now) silent.add(ip);
        }
        // UNA DIRECCION NUNCA SONDEADA VA ANTES QUE UN REINTENTO Y EL ORDEN ESTABLE CONSERVA EL DE LA VENTANA
        silent.sort(Comparator.comparingLong(ip -> window.entries.containsKey(ip) ? window.entries.get(ip).due : Long.MIN_VALUE));
        final int taken = (int) Math.min(silent.size(), Math.floor(window.tokens));
        window.tokens -= taken;
        return new Round(List.copyOf(known), List.copyOf(silent.subList(0, taken)));
    }

    // LO QUE RESPONDIO QUEDA CONOCIDO. UN CONOCIDO QUE FALLA KNOWN_MISSES RONDAS Y TODA MUDA SONDEADA ESPERAN EL DOBLE
    synchronized void observe(final String id, final List<Ip> probed, final Collection<Ip> answered, final long now) {
        final Window window = this.windows.get(id);
        if (window == null) return;
        final Set<Ip> alive = new HashSet<>(answered);
        for (final Ip ip: alive) {
            final Entry entry = window.entries.computeIfAbsent(ip, ignored -> new Entry());
            entry.known = true;
            entry.misses = 0;
            entry.retryMs = 0;
        }
        for (final Ip ip: probed) {
            if (alive.contains(ip)) continue;
            final Entry entry = window.entries.computeIfAbsent(ip, ignored -> new Entry());
            if (entry.known && ++entry.misses < KNOWN_MISSES) continue;
            entry.known = false;
            entry.retryMs = entry.retryMs == 0 ? FIRST_RETRY_MS : Math.min(MAX_RETRY_MS, entry.retryMs * 2);
            entry.due = now + entry.retryMs;
        }
    }

    // UNA RONDA: LO CONOCIDO Y LAS PISTAS (SIEMPRE) Y LAS MUDAS QUE ENTRARON EN EL CUPO
    record Round(List<Ip> known, List<Ip> silent) {
        List<Ip> all() {
            final List<Ip> all = new ArrayList<>(this.known);
            all.addAll(this.silent);
            return all;
        }
    }
    // CUPO ACUMULADO, INSTANTE DEL ULTIMO PLAN Y LO APRENDIDO DE CADA DIRECCION SONDEADA U OBSERVADA
    private static final class Window {
        final Map<Ip, Entry> entries = new HashMap<>();
        double tokens = FIRST_PASS_PER_SEC * BURST_SEC;
        long planned;
        Window(final long now) { this.planned = now; }
    }
    // CONOCIDA (RESPONDIO) O MUDA CON SU ESPERA VIGENTE Y SU PROXIMO TURNO
    private static final class Entry {
        boolean known;
        int misses;
        long retryMs, due;
    }
}
