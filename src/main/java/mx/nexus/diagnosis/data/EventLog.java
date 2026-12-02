package mx.nexus.diagnosis.data;

import java.util.*;

/** Historial de incidentes que agrupa síntomas relacionados y espera recuperaciones medidas. */
public final class EventLog {
    public static final int LIMIT = 300;

    /** Origen de un síntoma observado. */
    public enum Kind {NETWORK, GATEWAY, INTERNET, DNS, PING, OTHER}

    /** Entrada del registro con su incidente, estado, duración y cantidad de síntomas. */
    public record Entry(long id, long at, long updatedAt, State state, String title, String detail,
                        boolean active, long incidentId, long durationMs, int symptoms) {}

    private record Sample(Kind kind, State state, String title, String recovery, String detail, long at) {}

    private static final class Signal {
        Sample sample;
        long since;
        Incident incident;
    }

    private static final class Incident {
        long id, since, lastFailure, recoveredAt;
        final Map<String, Sample> evidence = new LinkedHashMap<>();
    }

    private final Map<String, Signal> signals = new LinkedHashMap<>();
    private final List<Incident> incidents = new ArrayList<>();
    private final Map<Long, Entry> history = new LinkedHashMap<>();
    private long sequence, revision;
    private long correlationMs = 10_000;

    /** Fija la ventana en milisegundos para agrupar síntomas, con un mínimo de 1500. */
    public synchronized void correlation(long millis) {
        correlationMs = Math.max(1_500, millis);
    }

    /** Devuelve la revisión del historial. */
    public synchronized long revision() {
        return revision;
    }

    /** Devuelve los eventos del más nuevo al más viejo. */
    public synchronized List<Entry> entries() {
        return history.values().stream().sorted(Comparator.comparingLong(Entry::id).reversed()).toList();
    }

    /** Agrega una nota ámbar sin incidente asociado. */
    public synchronized void note(String title, String detail, long at) {
        put(new Entry(++sequence, at, at, State.AMBER, title, detail, false, 0, 0, 1));
        trim();
    }

    /** Incorpora una medición. Un resultado desconocido nunca cierra un incidente. */
    public synchronized void observe(String key, Kind kind, State state, String title, String recovery,
                                     String detail, long at) {
        if (state == State.NEUTRAL) return;
        Signal signal = signals.computeIfAbsent(key, ignored -> new Signal());
        if (signal.sample != null && at < signal.sample.at()) return;
        boolean failed = state == State.BAD || state == State.AMBER;
        boolean wasFailed = signal.sample != null && signal.sample.state() != State.GOOD;
        signal.sample = new Sample(kind, state, title, recovery, detail, at);
        if (failed) {
            if (!wasFailed) signal.since = at;
            if (signal.incident == null) {
                signal.incident = new Incident();
                signal.incident.id = ++sequence;
                signal.incident.since = at;
                incidents.add(signal.incident);
            }
            signal.incident.evidence.put(key, signal.sample);
            signal.incident.lastFailure = Math.max(signal.incident.lastFailure, at);
            signal.incident.recoveredAt = 0;
            // LA CAUSA PUEDE LLEGAR DESPUÉS DEL SÍNTOMA: SE FUSIONAN TAMBIÉN LOS INCIDENTES YA VISIBLES.
            for (Incident other: List.copyOf(incidents)) {
                if (other == signal.incident || !related(signal.incident, other)) continue;
                Incident keep = signal.incident.id < other.id ? signal.incident : other;
                Incident drop = keep == other ? signal.incident : other;
                keep.since = Math.min(keep.since, drop.since);
                keep.lastFailure = Math.max(keep.lastFailure, drop.lastFailure);
                keep.recoveredAt = 0;
                keep.evidence.putAll(drop.evidence);
                for (Signal member: signals.values()) if (member.incident == drop) member.incident = keep;
                incidents.remove(drop);
                history.remove(drop.id);
                revision++;
            }
        }
        if (signal.incident != null) refresh(signal.incident, at);
        trim();
    }

    private boolean related(Incident left, Incident right) {
        for (Map.Entry<String, Sample> a: left.evidence.entrySet()) {
            for (Map.Entry<String, Sample> b: right.evidence.entrySet()) {
                Signal first = signals.get(a.getKey()), second = signals.get(b.getKey());
                Kind ka = a.getValue().kind(), kb = b.getValue().kind();
                Signal cause = explains(ka, kb) ? first : explains(kb, ka) ? second : null;
                if (cause == null) continue;
                Signal symptom = cause == first ? second : first;
                boolean nearStart = Math.abs(first.since - second.since) <= correlationMs;
                boolean ongoing = cause.sample.state() != State.GOOD && symptom.since >= cause.since
                        && Math.abs(cause.sample.at() - symptom.since) <= correlationMs;
                if (!nearStart && !ongoing) continue;
                // UNA CONEXIÓN EXTERNA CONFIRMADA CONTRADICE UNA CAÍDA GLOBAL POR ARP O ENLACE.
                Signal internet = signals.get("internet");
                if ((ka == Kind.GATEWAY || kb == Kind.GATEWAY || ka == Kind.NETWORK || kb == Kind.NETWORK)
                        && internet != null && internet.sample.state() == State.GOOD
                        && internet.sample.at() >= Math.min(first.since, second.since)) continue;
                return true;
            }
        }
        return false;
    }

    private static boolean explains(Kind cause, Kind symptom) {
        return switch (cause) {
            case NETWORK ->
                    symptom == Kind.GATEWAY || symptom == Kind.INTERNET || symptom == Kind.DNS || symptom == Kind.PING;
            case GATEWAY -> symptom == Kind.INTERNET || symptom == Kind.DNS || symptom == Kind.PING;
            case INTERNET -> symptom == Kind.DNS || symptom == Kind.PING;
            default -> false;
        };
    }

    /** Publica un evento resuelto tras un intervalo sin nuevos fallos del mismo incidente. */
    public synchronized void settle(long now) {
        for (Incident incident: List.copyOf(incidents)) {
            if (incident.recoveredAt == 0 || now - incident.recoveredAt < correlationMs) continue;
            List<Sample> recovered = incident.evidence.keySet().stream().map(signals::get)
                    .map(signal -> signal.sample).sorted(Comparator.comparing(Sample::kind)).toList();
            String title = recovered.stream().map(Sample::recovery).distinct().reduce((a, b) -> a + "; " + b).orElse("");
            long duration = Math.max(0, incident.recoveredAt - incident.since);
            Entry previous = history.get(incident.id);
            if (previous != null) put(new Entry(previous.id(), previous.at(), incident.recoveredAt, previous.state(),
                    previous.title(), previous.detail(), false, 0, duration, previous.symptoms()));
            String details = "Incidente #" + incident.id + " · Duración observada: " + duration(duration) + ".\n"
                    + recovered.stream().map(Sample::detail).distinct().reduce((a, b) -> a + "\n" + b).orElse("");
            put(new Entry(++sequence, incident.recoveredAt, incident.recoveredAt, State.GOOD, title, details,
                    false, incident.id, duration, recovered.size()));
            for (Signal signal: signals.values()) if (signal.incident == incident) signal.incident = null;
            incidents.remove(incident);
        }
        trim();
    }

    private void refresh(Incident incident, long at) {
        List<Sample> failed = incident.evidence.keySet().stream().map(signals::get).map(signal -> signal.sample)
                .filter(sample -> sample.state() != State.GOOD).sorted(Comparator.comparing(Sample::kind)).toList();
        if (failed.isEmpty()) {
            if (incident.recoveredAt == 0) incident.recoveredAt = incident.evidence.keySet().stream()
                    .map(signals::get).mapToLong(signal -> signal.sample.at()).max().orElse(at);
            return;
        }
        incident.recoveredAt = 0;
        List<Sample> evidence = incident.evidence.values().stream().sorted(Comparator.comparing(Sample::kind)).toList();
        State severity = evidence.stream().anyMatch(sample -> sample.state() == State.BAD) ? State.BAD : State.AMBER;
        boolean network = evidence.stream().anyMatch(sample -> sample.kind() == Kind.NETWORK);
        boolean upstream = evidence.stream().anyMatch(sample -> sample.kind().ordinal() <= Kind.INTERNET.ordinal());
        String title = evidence.stream().filter(sample -> !(sample.kind() == Kind.PING && upstream)
                        && !(sample.kind() == Kind.GATEWAY && network))
                .map(Sample::title).distinct().reduce((a, b) -> a + "; " + b).orElse("");
        String detail = evidence.stream().map(Sample::detail).distinct().reduce((a, b) -> a + "\n" + b).orElse("");
        // LOS VALORES CAMBIANTES ACTUALIZAN LA MISMA FILA; NO GENERAN UN EVENTO POR CADA SONDA.
        Entry previous = history.get(incident.id);
        if (previous != null && previous.title().equals(title) && previous.detail().equals(detail)
                && previous.state() == severity && previous.symptoms() == evidence.size()) return;
        put(new Entry(incident.id, incident.since, at, severity, title, detail, true, 0,
                Math.max(0, at - incident.since), evidence.size()));
    }

    /** Finaliza la observación sin inventar una recuperación al cambiar los ajustes o detener las sondas. */
    public synchronized void reset(long at, String reason) {
        for (Incident incident: incidents) {
            Entry entry = history.get(incident.id);
            if (entry != null) put(new Entry(entry.id(), entry.at(), at, entry.state(), entry.title(),
                    entry.detail() + "\nObservación interrumpida: " + reason, false, 0,
                    Math.max(0, at - entry.at()), entry.symptoms()));
        }
        signals.clear();
        incidents.clear();
    }

    /** Interrumpe una sonda conservando su evidencia y los otros síntomas que siguen bajo observación. */
    public synchronized void stop(String key, long at, String reason) {
        Signal signal = signals.remove(key);
        if (signal == null || signal.incident == null) return;
        Incident incident = signal.incident;
        Sample evidence = incident.evidence.remove(key);
        boolean only = incident.evidence.isEmpty();
        long id = only ? incident.id : ++sequence;
        put(new Entry(id, signal.since, at, evidence.state(), evidence.title(),
                evidence.detail() + "\nObservación interrumpida: " + reason, false, 0,
                Math.max(0, at - signal.since), 1));
        if (only) incidents.remove(incident);
        else {
            incident.since = incident.evidence.keySet().stream().map(signals::get).mapToLong(member -> member.since).min().orElse(at);
            refresh(incident, at);
        }
        trim();
    }

    private void put(Entry entry) {
        history.put(entry.id(), entry);
        revision++;
    }

    private void trim() {
        while (history.size() > LIMIT) {
            Long oldest = history.values().stream().filter(entry -> !entry.active()).map(Entry::id).findFirst()
                    .orElse(history.keySet().iterator().next());
            history.remove(oldest);
            revision++;
        }
    }

    /** Formatea una duración en milisegundos como segundos, minutos o horas. */
    public static String duration(long millis) {
        long seconds = Math.max(0, millis) / 1000;
        if (seconds < 60) return seconds + " s";
        if (seconds < 3600) return seconds / 60 + " min " + seconds % 60 + " s";
        return seconds / 3600 + " h " + seconds % 3600 / 60 + " min";
    }
}
