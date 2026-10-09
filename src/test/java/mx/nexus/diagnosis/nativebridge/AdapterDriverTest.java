package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.backend.Json;
import mx.nexus.diagnosis.backend.NetConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class AdapterDriverTest {
    private static final NetConfig.Target TARGET = new NetConfig.Target(22, "{e4cb9e34-ee81-4156-98f5-4eb1d809224c}");
    private static final String DEVICE = "PCI\\VEN_TEST&DEV_0001\\123";

    private static final AdapterDriver.Setting CHOICE = new AdapterDriver.Setting("*SpeedDuplex", "Speed & Duplex", List.of("0"),
            AdapterDriver.Kind.CHOICE, List.of(new AdapterDriver.Choice("0", "Automatic"), new AdapterDriver.Choice("6", "1 Gbps")), null, null, null, null, "", false, false);
    private static final AdapterDriver.Setting NUMBER = new AdapterDriver.Setting("*TransmitBuffers", "Transmit buffers", List.of("2048"),
            AdapterDriver.Kind.NUMBER, List.of(), 256L, 8184L, 8L, null, "", false, false);

    @Test
    void codecPreservesQuotedDriverDataWithoutCodeInterpolation() throws Exception {
        AdapterDriver.Edit edit = new AdapterDriver.Edit(TARGET, DEVICE,
                List.of(new AdapterDriver.Change("vendor'\"`$(Stop-Process)", List.of("before"), List.of("'\"`$(); \\ Español"))), true);
        byte[] payload = AdapterDriver.encode(edit);
        assertEquals(edit, AdapterDriver.decodeEdit(payload));
        assertTrue(new String(payload, StandardCharsets.UTF_8).contains("Español"));
        String command = AdapterDriver.encodedScript();
        assertFalse(command.contains(DEVICE));
        assertTrue(command.length() < 30000);
    }

    @Test
    void resultCodecPreservesFailureAndRollbackStatus() {
        AdapterDriver.Result result = new AdapterDriver.Result(false, true, false, "Se restauró el valor anterior.");
        assertEquals(result, AdapterDriver.decodeResult(AdapterDriver.encode(result)));
        assertNull(AdapterDriver.decodeResult("{\"applied\":\"true\"}".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void payloadIsBoundedAndMalformedRequestsAreRejected() {
        assertNull(AdapterDriver.decodeEdit(new byte[32769]));
        assertNull(AdapterDriver.decodeEdit("{\"ifIndex\":1.5}".getBytes(StandardCharsets.UTF_8)));
        assertNull(AdapterDriver.decodeEdit("null".getBytes(StandardCharsets.UTF_8)));
        AdapterDriver.Edit edit = new AdapterDriver.Edit(TARGET, DEVICE, List.of(new AdapterDriver.Change("x", List.of(""), List.of("x".repeat(40000)))), false);
        assertThrows(IllegalArgumentException.class, () -> AdapterDriver.encode(edit));
        assertThrows(IllegalArgumentException.class, () -> AdapterDriver.encode(new AdapterDriver.Edit(
                new NetConfig.Target(TARGET.ifIndex(), "{" + TARGET.ifGuid() + "}"), DEVICE, List.of(), false)));
    }

    @Test
    void recordsOwnImmutableCopies() {
        List<String> values = new ArrayList<>(List.of("0"));
        AdapterDriver.Change change = new AdapterDriver.Change("key", values, values);
        values.set(0, "1");
        assertEquals(List.of("0"), change.values());
        assertThrows(UnsupportedOperationException.class, () -> change.expected().add("2"));
    }

    @Test
    void acceptsOnlyDeclaredChoicesAndFreshIdentity() {
        AdapterDriver.Edit edit = edit(CHOICE, "6");
        assertEquals("", AdapterDriver.validate(edit, snapshot(CHOICE)));
        assertFalse(AdapterDriver.validate(edit(CHOICE, "1000"), snapshot(CHOICE)).isBlank());
        assertFalse(AdapterDriver.validate(new AdapterDriver.Edit(TARGET, "OTHER", edit.changes(), false), snapshot(CHOICE)).isBlank());
        NetConfig.Target stale = new NetConfig.Target(33, TARGET.ifGuid());
        assertFalse(AdapterDriver.validate(new AdapterDriver.Edit(stale, DEVICE, edit.changes(), false), snapshot(CHOICE)).isBlank());
        assertFalse(AdapterDriver.validate(new AdapterDriver.Edit(TARGET, DEVICE,
                List.of(new AdapterDriver.Change(CHOICE.key(), List.of("6"), List.of("0"))), false), snapshot(CHOICE)).isBlank());
    }

    @ParameterizedTest
    @ValueSource(strings = {"-1", "0", "255", "257", "8185", "999999999999999999999999", "NaN", "1.5", "0x100", "256\n"})
    void rejectsOutOfRangeOrMisalignedNumbers(String value) {
        assertFalse(AdapterDriver.validate(edit(NUMBER, value), snapshot(NUMBER)).isBlank());
    }

    @ParameterizedTest
    @ValueSource(strings = {"256", "264", "2048", "8184"})
    void acceptsNumericBoundsAndStep(String value) {
        assertEquals("", AdapterDriver.validate(edit(NUMBER, value), snapshot(NUMBER)));
    }

    @Test
    void stepValidationDoesNotOverflowLong() {
        AdapterDriver.Setting setting = new AdapterDriver.Setting("large", "Large", List.of("-9223372036854775808"),
                AdapterDriver.Kind.NUMBER, List.of(), Long.MIN_VALUE, Long.MAX_VALUE, 2L, null, "", false, false);
        assertEquals("", AdapterDriver.validate(edit(setting, "9223372036854775806"), snapshot(setting)));
        assertFalse(AdapterDriver.validate(edit(setting, "9223372036854775807"), snapshot(setting)).isBlank());
    }

    @Test
    void rejectsReadOnlyMissingDuplicateAndMultiValueChanges() {
        AdapterDriver.Setting setting = new AdapterDriver.Setting("DriverDesc", "Driver", List.of("name"), AdapterDriver.Kind.READ_ONLY,
                List.of(), null, null, null, null, "", false, false);
        assertFalse(AdapterDriver.validate(edit(setting, "other"), snapshot(setting)).isBlank());
        assertFalse(AdapterDriver.validate(edit(CHOICE, "6"), snapshot(NUMBER)).isBlank());
        AdapterDriver.Change change = edit(CHOICE, "6").changes().getFirst();
        assertFalse(AdapterDriver.validate(new AdapterDriver.Edit(TARGET, DEVICE, List.of(change, change), false), snapshot(CHOICE)).isBlank());
        assertFalse(AdapterDriver.validate(new AdapterDriver.Edit(TARGET, DEVICE,
                List.of(new AdapterDriver.Change(CHOICE.key(), CHOICE.values(), List.of("0", "6"))), false), snapshot(CHOICE)).isBlank());
    }

    @Test
    void validatesTextLengthAndRejectsControlCharacters() {
        AdapterDriver.Setting text = new AdapterDriver.Setting("vendor", "Vendor", List.of("text"), AdapterDriver.Kind.TEXT,
                List.of(), null, null, null, 8, "", false, false);
        assertEquals("", AdapterDriver.validate(edit(text, "12345678"), snapshot(text)));
        assertFalse(AdapterDriver.validate(edit(text, "123456789"), snapshot(text)).isBlank());
        assertFalse(AdapterDriver.validate(edit(text, "a\u0000b"), snapshot(text)).isBlank());
        assertFalse(AdapterDriver.validate(edit(text, ""), snapshot(text)).isBlank());
        AdapterDriver.Setting uppercase = new AdapterDriver.Setting("vendor", "Vendor", List.of("TEXT"), AdapterDriver.Kind.TEXT,
                List.of(), null, null, null, 8, "", true, true);
        assertEquals("", AdapterDriver.validate(edit(uppercase, ""), snapshot(uppercase)));
        assertEquals("", AdapterDriver.validate(edit(uppercase, "VALUE"), snapshot(uppercase)));
        assertFalse(AdapterDriver.validate(edit(uppercase, "Value"), snapshot(uppercase)).isBlank());
    }

    @Test
    void failedCaptureProvidesExplicitNotes() {
        AdapterDriver.Snapshot failed = AdapterDriver.capture(new NetConfig.Target(0, "invalid"));
        assertTrue(failed.values().isEmpty());
        assertFalse(failed.notes().isEmpty());
    }

    @Test
    void snapshotRetainsRawPropertiesAndUnsupportedSources() {
        String json = """
                {"ifIndex":22,"ifGuid":"{E4CB9E34-EE81-4156-98F5-4EB1D809224C}","deviceId":"test","name":"Ethernet",
                 "settings":[{"key":"*Buffers","label":"Buffers","values":["256"],"kind":"NUMBER","choices":[],"min":128,"max":1024,"step":8,"maxLength":null,"note":"driver"}],
                 "values":[{"section":"PnP","name":"ProblemCode","type":"UInt32","value":"0"},{"section":"Statistics","name":"RxError","type":"UInt64","value":"18446744073709551615"},
                    {"section":"PnP","name":"NullProperty","type":"String","value":null},{"section":"PnP","name":"LiteralProperty","type":"String","value":"(null)"}],
                 "notes":["Power management unavailable"]}
                """;
        AdapterDriver.Snapshot result = AdapterDriver.snapshot(json, TARGET);
        assertEquals(128L, result.settings().getFirst().min());
        assertEquals("18446744073709551615", result.values().get(1).value());
        assertNull(result.values().get(2).value());
        assertEquals("(null)", result.values().get(3).value());
        assertEquals(List.of("Power management unavailable"), result.notes());
        assertThrows(IllegalArgumentException.class, () -> AdapterDriver.snapshot(json, new NetConfig.Target(23, TARGET.ifGuid())));
    }

    @Test
    void powershellHonorsDriverMetadataWithoutInventedOptions() throws Exception {
        Map<String, Object> output = mockedPowerShell("""
                $property = [pscustomobject]@{ RegistryKeyword = 'Vendor'; DisplayName = 'Vendor'; RegistryValue = @('VALUE'); RegistryDataType = 1 }
                $parameters = @{ Vendor = @{ type = 'edit'; limittext = '8'; optional = '0'; uppercase = '1' } }
                $setting = Describe-Setting $property $parameters
                $errors = @()
                foreach ($value in @('', 'value', 'TOOLONGVALUE')) {
                    try { Validate-Change ([pscustomobject]@{ expected = @('VALUE'); values = @($value) }) $setting; $errors += '' }
                    catch { $errors += $_.Exception.Message }
                }
                Validate-Change ([pscustomobject]@{ expected = @('VALUE'); values = @('VALID') }) $setting
                $parameters.Vendor['unknownConstraint'] = 'x'
                $readonly = Describe-Setting $property $parameters
                $parameters.Vendor.Remove('unknownConstraint')
                $property.RegistryValue = @('invalid current')
                $unrestorable = Describe-Setting $property $parameters
                @{ kind = $setting.kind; uppercase = $setting.uppercase; optional = $setting.optional; errors = $errors; readonly = $readonly.kind;
                   unrestorable = $unrestorable.kind } | ConvertTo-Json -Depth 5 -Compress
                """);
        assertEquals("TEXT", output.get("kind"));
        assertEquals(true, output.get("uppercase"));
        assertEquals(false, output.get("optional"));
        assertEquals("READ_ONLY", output.get("readonly"));
        assertEquals("READ_ONLY", output.get("unrestorable"));
        assertTrue(((List<?>) output.get("errors")).stream().allMatch(error -> !error.toString().isBlank()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"success", "partial", "rollbackFailure", "restartFailure", "concurrent"})
    void powershellTransactionUsesMocksOnly(String scenario) throws Exception {
        String harness = """
                $script:state = @{ A = 'old-a'; B = 'old-b' }
                $script:writes = 0; $script:restarts = 0; $script:reads = 0
                function Find-Adapter($request) { return [pscustomobject]@{ Name = 'mock' } }
                function Read-Properties($adapter) {
                    $script:reads++
                    if ($scenario -eq 'concurrent' -and $script:reads -eq 2) { $script:state.B = 'external' }
                    return @([pscustomobject]@{ RegistryKeyword = 'A'; RegistryValue = @($script:state.A) },
                             [pscustomobject]@{ RegistryKeyword = 'B'; RegistryValue = @($script:state.B) })
                }
                function Set-NetAdapterAdvancedProperty {
                    param($InputObject, $RegistryValue, [switch]$NoRestart, $Confirm, $ErrorAction)
                    $script:writes++
                    if ($scenario -eq 'rollbackFailure' -and $InputObject.RegistryKeyword -eq 'A' -and $RegistryValue[0] -eq 'old-a') { throw 'rollback rejected' }
                    $script:state[$InputObject.RegistryKeyword] = $RegistryValue[0]
                    if ($scenario -in @('partial', 'rollbackFailure') -and $RegistryValue[0] -eq 'new-b') { throw 'failed after writing' }
                }
                function Restart-NetAdapter {
                    param($InputObject, $Confirm, $ErrorAction)
                    $script:restarts++
                    if ($scenario -eq 'restartFailure' -and $script:restarts -eq 1) { throw 'restart rejected' }
                }
                $plan = @(@{ key = 'A'; before = @('old-a'); after = @('new-a') }, @{ key = 'B'; before = @('old-b'); after = @('new-b') })
                $result = Commit-Changes ([pscustomobject]@{ restart = ($scenario -in @('success','restartFailure')) }) $plan
                @{ result = $result; state = $script:state; writes = $script:writes; restarts = $script:restarts } | ConvertTo-Json -Depth 5 -Compress
                """;
        Map<String, Object> output = mockedPowerShell("$scenario = '" + scenario + "'\n" + harness);
        @SuppressWarnings("unchecked") Map<String, Object> result = (Map<String, Object>) output.get("result");
        @SuppressWarnings("unchecked") Map<String, Object> state = (Map<String, Object>) output.get("state");
        if (scenario.equals("success")) {
            assertEquals(true, result.get("applied"));
            assertEquals("new-a", state.get("A"));
            assertEquals("new-b", state.get("B"));
            assertEquals(1L, output.get("restarts"));
        } else {
            assertEquals(false, result.get("applied"));
            assertEquals(!scenario.equals("rollbackFailure"), result.get("reverted"));
            assertEquals(scenario.equals("rollbackFailure"), result.get("restartRequired"));
            assertEquals(scenario.equals("rollbackFailure") ? "new-a" : "old-a", state.get("A"));
            assertEquals(scenario.equals("concurrent") ? "external" : "old-b", state.get("B"));
            if (scenario.equals("partial")) assertEquals(4L, output.get("writes"));
        }
    }

    private static Map<String, Object> mockedPowerShell(String harness) throws Exception {
        String root = System.getenv("SystemRoot");
        assumeTrue(root != null);
        Path powershell = Path.of(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        assumeTrue(Files.isRegularFile(powershell));
        String script;
        try (InputStream input = AdapterDriverTest.class.getResourceAsStream("/windows/adapter-driver.ps1")) {
            assertNotNull(input);
            script = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
        int entry = script.lastIndexOf("\ntry {\n    $inputJson");
        assertTrue(entry > 0);
        script = script.substring(0, entry) + "\n" + harness;
        Process process = new ProcessBuilder(powershell.toString(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand",
                AdapterDriver.encodedScript(script.getBytes(StandardCharsets.UTF_8))).start();
        try {
            assertTrue(process.waitFor(20, TimeUnit.SECONDS), "Mock transaction timed out");
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
            String errors = new String(process.getErrorStream().readAllBytes(), StandardCharsets.UTF_8).strip();
            Map<String, Object> result = Json.object(output);
            assertNotNull(result, output + errors);
            return result;
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    private static AdapterDriver.Snapshot snapshot(AdapterDriver.Setting setting) {
        return new AdapterDriver.Snapshot(TARGET, DEVICE, "Ethernet", 0, List.of(setting), List.of(), List.of());
    }

    private static AdapterDriver.Edit edit(AdapterDriver.Setting setting, String value) {
        return new AdapterDriver.Edit(TARGET, DEVICE, List.of(new AdapterDriver.Change(setting.key(), setting.values(), List.of(value))), false);
    }
}
