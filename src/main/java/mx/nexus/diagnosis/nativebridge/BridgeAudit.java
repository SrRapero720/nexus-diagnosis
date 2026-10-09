package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.IpTools;
import mx.nexus.diagnosis.backend.Json;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

// AUDITA EL PUENTE DE WINDOWS Y LOS REENVIOS ENTRE INTERFACES; LA DOBLE CONEXION SOLA NO SE DECLARA BUCLE.
public final class BridgeAudit {
    private static final Marker IT = MarkerManager.getMarker(BridgeAudit.class.getSimpleName());
    private static final String SCRIPT = "/windows/bridge-audit.ps1";
    private static final int IF_BRIDGE = 209, MAX_OUTPUT = 32 * 1024, MAX_ITEMS = 32, MAX_TEXT = 1024;

    private BridgeAudit() {}

    public enum Verdict {CLEAN, DUAL_NO_RELAY, BRIDGE_PRESENT, BRIDGE_RISK, ROUTING_ACTIVE, UNKNOWN}

    // LAS BANDERAS measured SEPARAN UN CERO REAL DE UNA API QUE NO PUDO CONSULTARSE.
    public record Audit(Verdict verdict, boolean ethernetActive, boolean wifiActive, boolean sameSubnet,
                        boolean bridgeMeasured, boolean bridgePresent, boolean sharingMeasured, boolean sharingEnabled,
                        boolean forwardingMeasured, boolean forwardingEnabled, List<String> ethernet,
                        List<String> wifi, List<String> bridges, List<String> sharedConnections,
                        List<String> forwardingInterfaces, String reason) {
        public Audit {
            verdict = verdict == null ? Verdict.UNKNOWN : verdict;
            ethernet = copy(ethernet);
            wifi = copy(wifi);
            bridges = copy(bridges);
            sharedConnections = copy(sharedConnections);
            forwardingInterfaces = copy(forwardingInterfaces);
            reason = bounded(reason);
        }
    }

    record Raw(boolean bridgeMeasured, List<String> bridges, String bridgeError,
               boolean sharingMeasured, List<String> shared, String sharingError,
               boolean forwardingMeasured, List<String> forwarding, String forwardingError) {}

    // SE EJECUTA EN EL PROCESO ELEVADO DEL DIAGNOSTICO PROFUNDO; POWERSHELL SOLO CARGA EL RECURSO FIJO EMPAQUETADO.
    public static Audit capture() {
        AdapterFacts.Snapshot snapshot = AdapterFacts.capture();
        if (!Privilege.elevated()) return assess(snapshot, new Raw(false, List.of(), "Proceso sin elevación",
                false, List.of(), "Proceso sin elevación", false, List.of(), "Proceso sin elevación"));
        try {
            Raw raw = decodeRaw(runScript());
            if (raw == null) return assess(snapshot, new Raw(false, List.of(), "Respuesta de PowerShell malformada",
                    false, List.of(), "Respuesta de PowerShell malformada",
                    false, List.of(), "Respuesta de PowerShell malformada"));
            return assess(snapshot, raw);
        } catch (IOException e) {
            LOGGER.warn(IT, "bridge audit failed: {}", e.getMessage());
            return assess(snapshot, new Raw(false, List.of(), e.getMessage(), false, List.of(), e.getMessage(),
                    false, List.of(), e.getMessage()));
        }
    }

    // CLASIFICACION PURA: UN PUENTE ACTIVO CON AMBOS MEDIOS ES RIESGO L2; ICS/ROUTING SOLO ES REENVIO L3.
    static Audit assess(AdapterFacts.Snapshot snapshot, Raw raw) {
        List<String> ethernet = new ArrayList<>(), wifi = new ArrayList<>(), bridges = new ArrayList<>(raw.bridges());
        List<AdapterFacts.Nic> ethernetNics = new ArrayList<>(), wifiNics = new ArrayList<>();
        boolean adaptersMeasured = snapshot != null && snapshot.nics() != null && !snapshot.nics().isEmpty();
        if (adaptersMeasured) for (AdapterFacts.Nic nic: snapshot.nics()) {
            if (nic == null || !nic.up() || nic.unicastV4().isEmpty() && nic.unicastV6().isEmpty()) continue;
            String label = nicLabel(nic);
            if (nic.category() == AdapterFacts.Category.ETHERNET) {
                ethernet.add(label);
                ethernetNics.add(nic);
            } else if (nic.category() == AdapterFacts.Category.WIFI) {
                wifi.add(label);
                wifiNics.add(nic);
            }
            if (nic.ifType() == IF_BRIDGE && !bridges.contains(label)) bridges.add(label);
        }
        boolean ethernetActive = !ethernet.isEmpty(), wifiActive = !wifi.isEmpty();
        boolean sameSubnet = sharedSubnet(ethernetNics, wifiNics);
        boolean bridgeMeasured = raw.bridgeMeasured() || adaptersMeasured;
        boolean bridgePresent = !bridges.isEmpty();
        boolean sharingEnabled = !raw.shared().isEmpty();
        boolean forwardingEnabled = !raw.forwarding().isEmpty();
        boolean dual = ethernetActive && wifiActive;
        Verdict verdict;
        if (bridgePresent && dual) verdict = Verdict.BRIDGE_RISK;
        else if (bridgePresent) verdict = Verdict.BRIDGE_PRESENT;
        else if (sharingEnabled || forwardingEnabled) verdict = Verdict.ROUTING_ACTIVE;
        else if (!adaptersMeasured || !bridgeMeasured || !raw.sharingMeasured() || !raw.forwardingMeasured())
            verdict = Verdict.UNKNOWN;
        else if (dual) verdict = Verdict.DUAL_NO_RELAY;
        else verdict = Verdict.CLEAN;
        String reason = evidence(verdict, sameSubnet, bridgeMeasured, raw.sharingMeasured(), raw.forwardingMeasured(), raw);
        List<String> details = new ArrayList<>();
        if (!ethernet.isEmpty()) details.add("Ethernet=" + String.join(", ", ethernet));
        if (!wifi.isEmpty()) details.add("Wi-Fi=" + String.join(", ", wifi));
        if (!bridges.isEmpty()) details.add("puente=" + String.join(", ", bridges));
        if (!raw.shared().isEmpty()) details.add("ICS=" + String.join(", ", raw.shared()));
        if (!raw.forwarding().isEmpty()) details.add("forwarding=" + String.join(", ", raw.forwarding()));
        if (!details.isEmpty()) reason += " · " + String.join(" · ", details);
        return new Audit(verdict, ethernetActive, wifiActive, sameSubnet, bridgeMeasured, bridgePresent,
                raw.sharingMeasured(), sharingEnabled, raw.forwardingMeasured(), forwardingEnabled,
                ethernet, wifi, bridges, raw.shared(), raw.forwarding(), reason);
    }

    public static byte[] encode(Audit audit) {
        if (audit == null) return new byte[0];
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("verdict", audit.verdict().name());
        fields.put("ethernetActive", audit.ethernetActive());
        fields.put("wifiActive", audit.wifiActive());
        fields.put("sameSubnet", audit.sameSubnet());
        fields.put("bridgeMeasured", audit.bridgeMeasured());
        fields.put("bridgePresent", audit.bridgePresent());
        fields.put("sharingMeasured", audit.sharingMeasured());
        fields.put("sharingEnabled", audit.sharingEnabled());
        fields.put("forwardingMeasured", audit.forwardingMeasured());
        fields.put("forwardingEnabled", audit.forwardingEnabled());
        fields.put("ethernet", join(audit.ethernet()));
        fields.put("wifi", join(audit.wifi()));
        fields.put("bridges", join(audit.bridges()));
        fields.put("shared", join(audit.sharedConnections()));
        fields.put("forwarding", join(audit.forwardingInterfaces()));
        fields.put("reason", audit.reason());
        return Json.write(fields).getBytes(StandardCharsets.UTF_8);
    }

    public static Audit decode(byte[] payload) {
        if (payload == null || payload.length == 0 || payload.length > MAX_OUTPUT) return null;
        Map<String, Object> fields = Json.object(new String(payload, StandardCharsets.UTF_8));
        if (fields == null) return null;
        for (String key: List.of("ethernetActive", "wifiActive", "sameSubnet", "bridgeMeasured", "bridgePresent",
                "sharingMeasured", "sharingEnabled", "forwardingMeasured", "forwardingEnabled"))
            if (!(fields.get(key) instanceof Boolean)) return null;
        for (String key: List.of("verdict", "ethernet", "wifi", "bridges", "shared", "forwarding", "reason"))
            if (!(fields.get(key) instanceof String)) return null;
        Verdict verdict;
        try {
            verdict = Verdict.valueOf(Json.str(fields, "verdict"));
        } catch (RuntimeException e) {
            return null;
        }
        return new Audit(verdict, Json.bool(fields, "ethernetActive"), Json.bool(fields, "wifiActive"),
                Json.bool(fields, "sameSubnet"), Json.bool(fields, "bridgeMeasured"), Json.bool(fields, "bridgePresent"),
                Json.bool(fields, "sharingMeasured"), Json.bool(fields, "sharingEnabled"),
                Json.bool(fields, "forwardingMeasured"), Json.bool(fields, "forwardingEnabled"),
                split(Json.str(fields, "ethernet")), split(Json.str(fields, "wifi")),
                split(Json.str(fields, "bridges")), split(Json.str(fields, "shared")),
                split(Json.str(fields, "forwarding")), Json.str(fields, "reason"));
    }

    private static Raw decodeRaw(String json) {
        Map<String, Object> fields = Json.object(json);
        if (fields == null) return null;
        return new Raw(Json.bool(fields, "bridgeMeasured"), split(Json.str(fields, "bridgeGuids")),
                Json.str(fields, "bridgeError"), Json.bool(fields, "sharingMeasured"),
                split(Json.str(fields, "sharedConnections")), Json.str(fields, "sharingError"),
                Json.bool(fields, "forwardingMeasured"), split(Json.str(fields, "forwardingInterfaces")),
                Json.str(fields, "forwardingError"));
    }

    private static String runScript() throws IOException {
        File system = UserFolders.system();
        if (system == null) throw new IOException("Windows PowerShell no está disponible");
        Path executable = system.toPath().resolve("WindowsPowerShell\\v1.0\\powershell.exe").toAbsolutePath();
        if (!Files.isRegularFile(executable)) throw new IOException("Windows PowerShell no está disponible");
        byte[] source;
        try (InputStream resource = BridgeAudit.class.getResourceAsStream(SCRIPT)) {
            if (resource == null) throw new IOException("Falta el recurso de auditoría de puente");
            source = resource.readAllBytes();
        }
        Process process = WinTools.process(executable.toString(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                "-EncodedCommand", AdapterDriver.encodedScript(source)).start();
        FutureTask<byte[]> output = new FutureTask<>(() -> read(process.getInputStream(), MAX_OUTPUT, process));
        FutureTask<byte[]> errors = new FutureTask<>(() -> read(process.getErrorStream(), 8192, process));
        Thread.ofVirtual().start(output);
        Thread.ofVirtual().start(errors);
        try {
            if (!process.waitFor(12, TimeUnit.SECONDS)) throw new IOException("La auditoría de puente agotó el tiempo");
            String json = new String(output.get(2, TimeUnit.SECONDS), StandardCharsets.UTF_8).strip();
            String error = new String(errors.get(2, TimeUnit.SECONDS), StandardCharsets.UTF_8).strip();
            if (process.exitValue() != 0 || json.isBlank())
                throw new IOException(error.isBlank() ? "PowerShell no devolvió la auditoría de puente" : bounded(error));
            return json;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Auditoría de puente cancelada", e);
        } catch (Exception e) {
            if (e instanceof IOException io) throw io;
            throw new IOException("No se pudo leer la auditoría de puente", e);
        } finally {
            if (process.isAlive()) process.destroyForcibly();
            output.cancel(true);
            errors.cancel(true);
        }
    }

    private static byte[] read(InputStream stream, int limit, Process process) throws IOException {
        try (stream; ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
            byte[] block = new byte[4096];
            int length;
            while ((length = stream.read(block)) >= 0) {
                if (bytes.size() + length > limit) {
                    process.destroyForcibly();
                    throw new IOException("La salida de la auditoría supera el límite");
                }
                bytes.write(block, 0, length);
            }
            return bytes.toByteArray();
        }
    }

    private static boolean sharedSubnet(List<AdapterFacts.Nic> ethernet, List<AdapterFacts.Nic> wifi) {
        for (AdapterFacts.Nic left: ethernet) for (AdapterFacts.Nic right: wifi)
            for (IphlpUnicast a: left.unicastV4()) for (IphlpUnicast b: right.unicastV4()) {
                if (a.prefix() != b.prefix() || a.prefix() < 1 || a.prefix() > 32) continue;
                InetAddress aa = IpTools.parseIp(a.ip());
                InetAddress bb = IpTools.parseIp(b.ip());
                if (aa == null || bb == null || aa.getAddress().length != 4 || bb.getAddress().length != 4) continue;
                int mask = a.prefix() == 32 ? -1 : -1 << (32 - a.prefix());
                byte[] av = aa.getAddress(), bv = bb.getAddress();
                int ai = (av[0] & 255) << 24 | (av[1] & 255) << 16 | (av[2] & 255) << 8 | av[3] & 255;
                int bi = (bv[0] & 255) << 24 | (bv[1] & 255) << 16 | (bv[2] & 255) << 8 | bv[3] & 255;
                if ((ai & mask) == (bi & mask)) return true;
            }
        return false;
    }

    private static String evidence(Verdict verdict, boolean sameSubnet, boolean bridgeMeasured,
                                   boolean sharingMeasured, boolean forwardingMeasured, Raw raw) {
        String base = switch (verdict) {
            case BRIDGE_RISK -> "Puente de Windows presente con Ethernet y Wi-Fi activos";
            case BRIDGE_PRESENT -> "Puente de Windows presente; no están activos ambos medios";
            case ROUTING_ACTIVE -> "Hay reenvío IP o conexión compartida; esto no demuestra un bucle L2";
            case DUAL_NO_RELAY -> "Ethernet y Wi-Fi activos" + (sameSubnet ? " en la misma subred" : "")
                    + ", sin puente ni reenvío detectados";
            case CLEAN -> "Sin puente, reenvío ni doble conexión Ethernet/Wi-Fi";
            case UNKNOWN -> "La auditoría no pudo verificar todas las superficies";
        };
        List<String> failures = new ArrayList<>();
        if (!bridgeMeasured) failures.add("bridge=" + bounded(raw.bridgeError()));
        if (!sharingMeasured) failures.add("ICS=" + bounded(raw.sharingError()));
        if (!forwardingMeasured) failures.add("forwarding=" + bounded(raw.forwardingError()));
        return failures.isEmpty() ? base : base + " · " + String.join(" · ", failures);
    }

    private static String nicLabel(AdapterFacts.Nic nic) {
        String name = nic.friendly() == null || nic.friendly().isBlank() ? nic.description() : nic.friendly();
        if (name == null || name.isBlank()) name = "Interfaz " + nic.ifIndex();
        return bounded(name) + " [if=" + nic.ifIndex() + ", " + bounded(nic.guid()) + "]";
    }

    private static List<String> copy(List<String> values) {
        if (values == null || values.isEmpty()) return List.of();
        List<String> out = new ArrayList<>();
        for (String value: values) if (value != null && !value.isBlank() && out.size() < MAX_ITEMS) out.add(bounded(value));
        return List.copyOf(out);
    }

    private static String join(List<String> values) {
        return String.join("\n", copy(values));
    }

    private static List<String> split(String value) {
        if (value == null || value.isBlank()) return List.of();
        return copy(List.of(value.split("\\R")));
    }

    private static String bounded(String value) {
        if (value == null) return "";
        String text = value.replace('\0', ' ').strip();
        return text.length() <= MAX_TEXT ? text : text.substring(0, MAX_TEXT);
    }
}
