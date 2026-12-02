package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.support.Json;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Tipos de dispositivo elegidos por el usuario y orden manual de la tabla de cada red, guardados en
 * {@code devices.json} junto a {@code settings.toml}. Un equipo se identifica por su MAC unicast o, sin ella, por su IP
 * dentro de su red ({@code ip:<ip>@<red>}). Es seguro entre hilos.
 */
public final class DeviceOverrides {
    private static final Marker IT = MarkerManager.getMarker(DeviceOverrides.class.getSimpleName());
    /** Nombre del archivo en la carpeta de configuración. */
    public static final String FILE = "devices.json";
    // COTAS DEL ARCHIVO: TAMAÑO, TIPOS ELEGIDOS, REDES CON ORDEN, EQUIPOS POR ORDEN Y LARGO DE CADA CLAVE
    private static final int VERSION = 1, MAX_FILE_BYTES = 262_144, MAX_KINDS = 1_024, MAX_SEGMENTS = 64, MAX_ORDER = 512,
            MAX_KEY = 200;
    // UNA SOLA INSTANCIA POR PROCESO: EN MEMORIA HASTA QUE LA INTERFAZ REGISTRA LA CARPETA DE CONFIGURACION
    private static final DeviceOverrides SHARED = new DeviceOverrides(null);

    // FOTO INMUTABLE QUE LEEN LOS GETTERS SIN CANDADO: EL INVENTARIO LA CONSULTA POR CADA EQUIPO BAJO SUS PROPIOS MONITORES
    private record Snapshot(Map<String, DeviceKind> kinds, Map<String, List<String>> orders) {}
    // JSON DE UNA VERSION, SU NUMERO Y EL ARCHIVO DESTINO. SOLO SE ESCRIBE SI NINGUNA VERSION MAS NUEVA LLEGO ANTES AL DISCO
    private record Pending(long sequence, Path file, String json) {}

    private volatile Snapshot state = new Snapshot(Map.of(), Map.of());
    // ESCRITORES: EL MONITOR DE LA INSTANCIA ORDENA LOS CAMBIOS Y disk SERIALIZA EL ARCHIVO FUERA DE ESE MONITOR
    private final Object disk = new Object();
    private Path file;
    private long sequence, written;
    private boolean readWarned, writeWarned;

    /** Abre los ajustes de {@code file} o los mantiene solo en memoria con null. Un archivo dañado empieza vacío. */
    public DeviceOverrides(Path file) {
        this.load(file);
    }

    /** Devuelve la instancia compartida por el inventario y la interfaz. */
    public static DeviceOverrides shared() {
        return SHARED;
    }

    /** Carga en la instancia compartida el archivo de {@code directory} y guarda ahí los cambios siguientes. */
    public static void register(Path directory) {
        SHARED.load(directory == null ? null : directory.resolve(FILE));
    }

    /** Devuelve la clave estable del equipo: {@code mac:<MAC>} con MAC unicast o {@code ip:<ip>@<red>} sin ella. */
    public static String key(String segmentId, Device device) {
        if (device == null) throw new IllegalArgumentException("Device is required");
        if (device.mac() != null && device.mac().unicast()) return "mac:" + device.mac().text();
        if (segmentId == null || segmentId.isBlank()) throw new IllegalArgumentException("A device without MAC needs its network id");
        return "ip:" + device.ip().identity().text() + '@' + segmentId;
    }

    /** Devuelve el tipo elegido por el usuario para el equipo de esa red, o null si no eligió ninguno. Nunca espera un candado. */
    public DeviceKind kind(String segmentId, Device device) {
        Map<String, DeviceKind> kinds = this.state.kinds();
        if (kinds.isEmpty() || device == null
                || (device.mac() == null || !device.mac().unicast()) && (segmentId == null || segmentId.isBlank())) return null;
        return kinds.get(key(segmentId, device));
    }

    /** Fija el tipo elegido por el usuario y lo guarda. Con null vuelve al tipo automático. Escribe a disco: no llamar desde FX. */
    public void kind(String segmentId, Device device, DeviceKind kind) {
        String key = key(segmentId, device);
        if (key.length() > MAX_KEY) throw new IllegalArgumentException("Device key is too long");
        Pending pending;
        synchronized (this) {
            Map<String, DeviceKind> kinds = new LinkedHashMap<>(this.state.kinds());
            if (kind == null ? kinds.remove(key) == null : kind == kinds.put(key, kind)) return;
            // EL MAS ANTIGUO SALE PRIMERO AL LLENARSE: EL ARCHIVO NUNCA CRECE SIN LIMITE
            while (kinds.size() > MAX_KINDS) kinds.remove(kinds.keySet().iterator().next());
            pending = this.publish(new Snapshot(Collections.unmodifiableMap(kinds), this.state.orders()));
        }
        this.save(pending);
    }

    /** Devuelve el orden manual de las claves de equipo de esa red, vacío si el usuario no reordenó. Nunca espera un candado. */
    public List<String> order(String segmentId) {
        return segmentId == null ? List.of() : this.state.orders().getOrDefault(segmentId, List.of());
    }

    /** Guarda el orden manual de las claves de equipo de esa red ({@link #key}). Una lista vacía lo borra. Escribe a disco: no llamar desde FX. */
    public void order(String segmentId, List<String> deviceKeys) {
        if (segmentId == null || segmentId.isBlank() || segmentId.length() > MAX_KEY) throw new IllegalArgumentException("Invalid network id");
        Set<String> unique = new LinkedHashSet<>();
        if (deviceKeys != null) for (String key: deviceKeys)
            if (key != null && !key.isBlank() && key.length() <= MAX_KEY && unique.size() < MAX_ORDER) unique.add(key);
        List<String> order = List.copyOf(unique);
        Pending pending;
        synchronized (this) {
            Map<String, List<String>> orders = new LinkedHashMap<>(this.state.orders());
            if (order.isEmpty() ? orders.remove(segmentId) == null : order.equals(orders.put(segmentId, order))) return;
            while (orders.size() > MAX_SEGMENTS) orders.remove(orders.keySet().iterator().next());
            pending = this.publish(new Snapshot(this.state.kinds(), Collections.unmodifiableMap(orders)));
        }
        this.save(pending);
    }

    // BAJO EL MONITOR: PUBLICA LA FOTO NUEVA Y ARMA SU JSON CON EL NUMERO DE VERSION SIGUIENTE. null SIN ARCHIVO
    private Pending publish(Snapshot next) {
        this.state = next;
        if (this.file == null) return null;
        Map<String, Object> kinds = new LinkedHashMap<>();
        for (var entry: next.kinds().entrySet()) kinds.put(entry.getKey(), entry.getValue().name());
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("version", VERSION);
        root.put("kinds", kinds);
        root.put("orders", new LinkedHashMap<String, Object>(next.orders()));
        return new Pending(++this.sequence, this.file, Json.write(root));
    }

    // LECTURA TOLERANTE: SIN ARCHIVO EMPIEZA VACIO. UN ENLACE, UN ARCHIVO ENORME O UN JSON DAÑADO TAMBIEN, CON UN AVISO
    private synchronized void load(Path path) {
        this.file = path;
        this.state = new Snapshot(Map.of(), Map.of());
        if (path == null) return;
        Map<String, Object> root;
        try {
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) this.warnRead(path, "it is not a regular file", null);
                return;
            }
            if (Files.size(path) > MAX_FILE_BYTES) {
                this.warnRead(path, "it exceeds " + MAX_FILE_BYTES + " bytes", null);
                return;
            }
            root = Json.object(Files.readString(path, StandardCharsets.UTF_8));
        } catch (NoSuchFileException absent) {
            return;
        } catch (IOException | RuntimeException unreadable) {
            this.warnRead(path, "it cannot be read", unreadable);
            return;
        }
        if (root == null) {
            this.warnRead(path, "it is not valid JSON", null);
            return;
        }
        // CADA ENTRADA INVALIDA SE DESCARTA SOLA. LAS VALIDAS SOBREVIVEN
        Map<String, DeviceKind> kinds = new LinkedHashMap<>();
        Map<String, List<String>> orders = new LinkedHashMap<>();
        if (root.get("kinds") instanceof Map<?, ?> stored) for (var entry: stored.entrySet()) {
            if (kinds.size() >= MAX_KINDS) break;
            if (!(entry.getKey() instanceof String key) || !(entry.getValue() instanceof String name) || key.length() > MAX_KEY
                    || !(key.startsWith("mac:") || key.startsWith("ip:"))) continue;
            try { kinds.put(key, DeviceKind.valueOf(name)); }
            catch (IllegalArgumentException unknown) { /* UN TIPO QUE YA NO EXISTE VUELVE AL AUTOMATICO. */ }
        }
        if (root.get("orders") instanceof Map<?, ?> stored) for (var entry: stored.entrySet()) {
            if (orders.size() >= MAX_SEGMENTS) break;
            if (!(entry.getKey() instanceof String segment) || segment.isBlank() || segment.length() > MAX_KEY
                    || !(entry.getValue() instanceof List<?> values)) continue;
            Set<String> unique = new LinkedHashSet<>();
            for (Object value: values)
                if (value instanceof String key && !key.isBlank() && key.length() <= MAX_KEY && unique.size() < MAX_ORDER) unique.add(key);
            if (!unique.isEmpty()) orders.put(segment, List.copyOf(unique));
        }
        this.state = new Snapshot(Collections.unmodifiableMap(kinds), Collections.unmodifiableMap(orders));
    }

    // ESCRITURA ATOMICA FUERA DEL MONITOR DE LOS CAMBIOS: ARCHIVO TEMPORAL NUEVO EN LA MISMA CARPETA (LA PROTEGIDA DE
    // CrashReporter SI EL PROCESO ES ELEVADO) Y RENOMBRADO ENCIMA. UNA VERSION MAS VIEJA QUE LA YA ESCRITA SE DESCARTA
    private void save(Pending pending) {
        if (pending == null) return;
        synchronized (this.disk) {
            if (pending.sequence() <= this.written) return;
            Path temp = null;
            try {
                Path directory = pending.file().toAbsolutePath().getParent();
                Files.createDirectories(directory);
                temp = Files.createTempFile(directory, "devices", ".tmp");
                Files.writeString(temp, pending.json(), StandardCharsets.UTF_8);
                try {
                    Files.move(temp, pending.file(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (AtomicMoveNotSupportedException unsupported) {
                    Files.move(temp, pending.file(), StandardCopyOption.REPLACE_EXISTING);
                }
                temp = null;
                this.written = pending.sequence();
            } catch (IOException | RuntimeException failure) {
                if (!this.writeWarned) LOGGER.warn(IT, "Device overrides could not be saved to {}", pending.file(), failure);
                this.writeWarned = true;
            } finally {
                if (temp != null) try { Files.deleteIfExists(temp); } catch (IOException ignored) { /* EL TEMPORAL QUEDA HUERFANO. */ }
            }
        }
    }

    private void warnRead(Path path, String reason, Throwable failure) {
        if (!this.readWarned) LOGGER.warn(IT, "Device overrides at {} were ignored because {}", path, reason, failure);
        this.readWarned = true;
    }
}
