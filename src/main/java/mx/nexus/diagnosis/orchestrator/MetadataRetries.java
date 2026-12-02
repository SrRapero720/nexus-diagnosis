package mx.nexus.diagnosis.orchestrator;

import java.util.EnumMap;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** Plazos de reintento de metadatos con un plazo propio por campo, así resolver el nombre no oculta una impresora aún no detectada. */
public final class MetadataRetries {
    /** Campo de metadatos que se reintenta de forma independiente. */
    public enum Field {
        NAME, SERVICE
    }
    private static final long SUCCESS_TTL_MS = 10 * 60_000L;
    private static final long BASE_RETRY_MS = 30_000L;
    private static final long MAX_RETRY_MS = 5 * 60_000L;
    private final Map<String, EnumMap<Field, Attempt>> attempts = new HashMap<>();
    private long sequence;

    /** Reserva el intento del campo y devuelve su token, o 0 si está en curso o aún no toca reintentar. */
    public synchronized long claim(String identity, Field field, long now) {
        Attempt attempt = attempts.computeIfAbsent(identity, ignored -> new EnumMap<>(Field.class))
                .computeIfAbsent(field, ignored -> new Attempt());
        if (attempt.running || now < attempt.nextAt) return 0;
        attempt.running = true;
        attempt.token = ++sequence;
        return attempt.token;
    }

    /** Cierra el intento con el token dado y programa el siguiente según el resultado, con espera creciente si falló. */
    public synchronized void complete(String identity, Field field, long token, boolean useful, long now) {
        EnumMap<Field, Attempt> fields = attempts.get(identity);
        Attempt attempt = fields == null ? null : fields.get(field);
        if (attempt == null || !attempt.running || attempt.token != token) return;
        attempt.running = false;
        if (useful) {
            attempt.failures = 0;
            attempt.nextAt = now + SUCCESS_TTL_MS;
        } else {
            attempt.failures = Math.min(5, attempt.failures + 1);
            attempt.nextAt = now + Math.min(MAX_RETRY_MS, BASE_RETRY_MS << (attempt.failures - 1));
        }
    }

    /** Libera el intento con el token dado sin cambiar su próximo plazo. */
    public synchronized void abandon(String identity, Field field, long token) {
        EnumMap<Field, Attempt> fields = attempts.get(identity);
        Attempt attempt = fields == null ? null : fields.get(field);
        if (attempt != null && attempt.token == token) attempt.running = false;
    }

    /** Conserva solo las identidades indicadas y descarta el resto. */
    public synchronized void retain(Set<String> identities) { attempts.keySet().retainAll(identities); }

    /** Descarta todos los intentos registrados. */
    public synchronized void clear() { attempts.clear(); }

    private static final class Attempt { boolean running; int failures; long nextAt; long token; }
}
