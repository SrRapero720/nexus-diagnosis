package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.support.Threads;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica que los tipos elegidos y el orden manual se guarden acotados, atómicos y tolerantes a archivos dañados. */
@DisplayName("Tipos elegidos y orden manual de dispositivos")
public class DeviceOverridesTest {
    private static final Device PRINTER = new Device(Ip.parse("192.168.1.40"), Mac.parse("3C:2A:F4:11:22:33"), false, null, null);
    private static final Device REMOTE = new Device(Ip.parse("10.8.0.7"), null, false, null, null);

    @Nested
    @DisplayName("Claves")
    class Keys {
        @Test
        @DisplayName("La MAC unicast identifica al equipo y sin ella la IP dentro de su red")
        void macOrIpInsideItsNetwork() {
            assertEquals("mac:3C:2A:F4:11:22:33", DeviceOverrides.key("lan:5:192.168.1.0/24", PRINTER));
            assertEquals("ip:10.8.0.7@vpn:9:guid", DeviceOverrides.key("vpn:9:guid", REMOTE));
            assertThrows(IllegalArgumentException.class, () -> DeviceOverrides.key(" ", REMOTE));
            assertThrows(IllegalArgumentException.class, () -> DeviceOverrides.key("lan", null));
            DeviceOverrides overrides = new DeviceOverrides(null);
            assertNull(overrides.kind(null, REMOTE), "a lookup without network never throws");
        }
    }

    @Nested
    @DisplayName("Persistencia")
    class Persistence {
        @Test
        @DisplayName("Tipos y orden sobreviven a una nueva instancia y se pueden quitar")
        void kindsAndOrdersRoundTrip(@TempDir Path directory) throws Exception {
            Path file = directory.resolve(DeviceOverrides.FILE);
            DeviceOverrides first = new DeviceOverrides(file);
            first.kind("lan", PRINTER, DeviceKind.PRINTER);
            first.kind("vpn", REMOTE, DeviceKind.NAS);
            first.order("lan", List.of("mac:3C:2A:F4:11:22:33", "ip:192.168.1.9@lan", "mac:3C:2A:F4:11:22:33", " "));
            DeviceOverrides second = new DeviceOverrides(file);
            assertEquals(DeviceKind.PRINTER, second.kind("other-network", PRINTER), "a MAC key follows the device to any network");
            assertEquals(DeviceKind.NAS, second.kind("vpn", REMOTE));
            assertNull(second.kind("lan", REMOTE));
            assertEquals(List.of("mac:3C:2A:F4:11:22:33", "ip:192.168.1.9@lan"), second.order("lan"), "keys are unique and never blank");
            second.kind("vpn", REMOTE, null);
            second.order("lan", List.of());
            DeviceOverrides third = new DeviceOverrides(file);
            assertNull(third.kind("vpn", REMOTE));
            assertEquals(List.of(), third.order("lan"));
            try (var files = Files.list(directory)) {
                assertEquals(List.of(file), files.toList(), "the atomic write leaves no temporary file");
            }
        }

        @Test
        @DisplayName("Un archivo dañado, enorme o que no es archivo empieza vacío y se reescribe")
        void damagedFilesStartEmpty(@TempDir Path directory) throws Exception {
            Path file = directory.resolve(DeviceOverrides.FILE);
            Files.writeString(file, "{\"kinds\": {\"mac:3C:2A:F4:11:22:33\": ", StandardCharsets.UTF_8);
            DeviceOverrides damaged = new DeviceOverrides(file);
            assertNull(damaged.kind("lan", PRINTER));
            damaged.kind("lan", PRINTER, DeviceKind.SCANNER);
            assertEquals(DeviceKind.SCANNER, new DeviceOverrides(file).kind("lan", PRINTER));
            Files.writeString(file, "{\"kinds\":{\"mac:3C:2A:F4:11:22:33\":\"TOASTER\",\"bogus\":\"PRINTER\",\"ip:10.8.0.7@vpn\":\"NAS\"}}");
            DeviceOverrides partial = new DeviceOverrides(file);
            assertNull(partial.kind("lan", PRINTER), "an unknown kind falls back to the automatic one");
            assertEquals(DeviceKind.NAS, partial.kind("vpn", REMOTE), "valid entries survive the invalid ones");
            Files.writeString(file, " ".repeat(300_000));
            assertNull(new DeviceOverrides(file).kind("vpn", REMOTE));
            Path folder = Files.createDirectories(directory.resolve("odd").resolve(DeviceOverrides.FILE));
            assertNull(new DeviceOverrides(folder).kind("vpn", REMOTE), "a folder in place of the file is ignored");
        }

        @Test
        @DisplayName("Escrituras simultáneas dejan en disco la última versión, nunca una vieja que llegó tarde")
        void concurrentWritesKeepTheNewestVersion(@TempDir Path directory) throws Exception {
            Path file = directory.resolve(DeviceOverrides.FILE);
            DeviceOverrides overrides = new DeviceOverrides(file);
            List<Device> devices = new ArrayList<>();
            IntStream.range(0, 8).forEach(i -> devices.add(new Device(Ip.v4(0xC0A8_0100L + i), null, false, null, null)));
            List<Thread> writers = new ArrayList<>();
            for (Device device: devices) writers.add(Threads.start("overrides-writer", () -> {
                for (int round = 0; round < 26; round++)
                    overrides.kind("lan", device, round % 2 == 0 ? DeviceKind.IOT : DeviceKind.CAMERA);
            }));
            for (Thread writer: writers) writer.join(10_000);
            DeviceOverrides reloaded = new DeviceOverrides(file);
            for (Device device: devices) {
                // LA LECTURA EN MEMORIA NO TOMA CANDADO Y EL ARCHIVO TERMINA IGUAL A ELLA
                assertEquals(DeviceKind.CAMERA, overrides.kind("lan", device));
                assertEquals(DeviceKind.CAMERA, reloaded.kind("lan", device));
            }
        }
    }

    @Nested
    @DisplayName("Cotas")
    class Bounds {
        @Test
        @DisplayName("Los tipos, las redes y el orden quedan acotados descartando lo más antiguo")
        void entriesAreBounded() {
            DeviceOverrides overrides = new DeviceOverrides(null);
            List<Device> devices = new ArrayList<>();
            IntStream.range(0, 1_030).forEach(i -> devices.add(new Device(Ip.v4(0x0A00_0000L + i), null, false, null, null)));
            for (Device device: devices) overrides.kind("vpn", device, DeviceKind.IOT);
            assertNull(overrides.kind("vpn", devices.getFirst()), "the oldest choice leaves first");
            assertEquals(DeviceKind.IOT, overrides.kind("vpn", devices.getLast()));
            List<String> keys = IntStream.range(0, 600).mapToObj(i -> "ip:10.0.0." + i + "@vpn").toList();
            overrides.order("vpn", keys);
            assertEquals(512, overrides.order("vpn").size());
            for (int i = 0; i < 70; i++) overrides.order("net-" + i, List.of("mac:00:00:00:00:00:01"));
            assertTrue(overrides.order("vpn").isEmpty(), "the oldest network order leaves first");
            assertEquals(1, overrides.order("net-69").size());
            assertThrows(IllegalArgumentException.class, () -> overrides.order(" ", List.of("x")));
        }
    }
}
