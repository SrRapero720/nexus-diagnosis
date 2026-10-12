package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import mx.nexus.diagnosis.component.AdapterFacts;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Device;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// VALIDACION, METADATOS DEL CONTROLADOR Y TRANSACCION CON UN BACKEND EN MEMORIA; LA CAPTURA REAL ES SOLO LECTURA.
class AdapterDriverTest {
    private static final Adapter.Target TARGET = new Adapter.Target(22, "{e4cb9e34-ee81-4156-98f5-4eb1d809224c}");
    private static final String DEVICE = "PCI\\VEN_TEST&DEV_0001\\123";

    private static final AdapterDriver.Setting CHOICE = new AdapterDriver.Setting("*SpeedDuplex", "Speed & Duplex", List.of("0"),
            AdapterDriver.Kind.CHOICE, List.of(new AdapterDriver.Choice("0", "Automatic"), new AdapterDriver.Choice("6", "1 Gbps")), null, null, null, null, "", false, false);
    private static final AdapterDriver.Setting NUMBER = new AdapterDriver.Setting("*TransmitBuffers", "Transmit buffers", List.of("2048"),
            AdapterDriver.Kind.NUMBER, List.of(), 256L, 8184L, 8L, null, "", false, false);

    @Test
    void codecPreservesQuotedDriverData() {
        AdapterDriver.Edit edit = new AdapterDriver.Edit(TARGET, DEVICE,
                List.of(new AdapterDriver.Change("vendor'\"`$(Stop-Process)", List.of("before"), List.of("'\"`$(); \\ Español"))), true);
        byte[] payload = AdapterDriver.encode(edit);
        assertEquals(edit, AdapterDriver.decodeEdit(payload));
        assertTrue(new String(payload, StandardCharsets.UTF_8).contains("Español"));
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
                new Adapter.Target(TARGET.ifIndex(), "{" + TARGET.ifGuid() + "}"), DEVICE, List.of(), false)));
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
        Adapter.Target stale = new Adapter.Target(33, TARGET.ifGuid());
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
        AdapterDriver.Snapshot failed = AdapterDriver.capture(new Adapter.Target(0, "invalid"));
        assertTrue(failed.values().isEmpty());
        assertFalse(failed.notes().isEmpty());
    }

    @Test
    void driverMetadataDefinesTextRulesWithoutInventedOptions() {
        // LAS CLAVES DE Ndi\Params NO DISTINGUEN MAYUSCULAS (Realtek PUBLICA type Y default EN MINUSCULAS)
        Map<String, String> meta = new LinkedHashMap<>(Map.of("ParamDesc", "Vendor", "type", "edit", "LimitText", "8", "Optional", "0", "UpperCase", "1"));
        AdapterDriver.Setting setting = AdapterDriver.describe(property("Vendor", List.of("VALUE"), Registry.REG_SZ, meta, List.of()));
        assertEquals(AdapterDriver.Kind.TEXT, setting.kind());
        assertTrue(setting.uppercase());
        assertFalse(setting.optional());
        assertEquals(8, setting.maxLength());
        for (String invalid: List.of("", "value", "TOOLONGVALUE")) assertFalse(AdapterDriver.validate(edit(setting, invalid), snapshot(setting)).isBlank());
        assertEquals("", AdapterDriver.validate(edit(setting, "VALID"), snapshot(setting)));
        meta.put("unknownConstraint", "x");
        assertEquals(AdapterDriver.Kind.READ_ONLY, AdapterDriver.describe(property("Vendor", List.of("VALUE"), Registry.REG_SZ, meta, List.of())).kind());
        meta.remove("unknownConstraint");
        AdapterDriver.Setting unrestorable = AdapterDriver.describe(property("Vendor", List.of("invalid current"), Registry.REG_SZ, meta, List.of()));
        assertEquals(AdapterDriver.Kind.READ_ONLY, unrestorable.kind());
        assertTrue(unrestorable.note().contains("restauración"));
    }

    @Test
    void numericMetadataUsesProviderDefaultsAndRejectsOtherBases() {
        // EL PROVEEDOR CIM PUBLICA Base 10 Y Step 1 SI Ndi\Params LOS OMITE (TP-Link PreferBandRSSIThreshold)
        AdapterDriver.Setting defaults = AdapterDriver.describe(property("Threshold", List.of("25"), Registry.REG_SZ,
                Map.of("ParamDesc", "Threshold", "Type", "int", "Min", "0", "Max", "100"), List.of()));
        assertEquals(AdapterDriver.Kind.NUMBER, defaults.kind());
        assertEquals(1L, defaults.step());
        assertEquals(AdapterDriver.Kind.READ_ONLY, AdapterDriver.describe(property("Hex", List.of("10"), Registry.REG_SZ,
                Map.of("ParamDesc", "Hex", "Type", "dword", "Min", "0", "Max", "255", "Base", "16"), List.of())).kind());
        assertEquals(AdapterDriver.Kind.READ_ONLY, AdapterDriver.describe(property("Unbounded", List.of("10"), Registry.REG_SZ,
                Map.of("ParamDesc", "Unbounded", "Type", "long"), List.of())).kind());
        // UN VALOR FUERA DE PASO NO PUEDE RESTAURARSE CON GARANTIA
        assertEquals(AdapterDriver.Kind.READ_ONLY, AdapterDriver.describe(property("Buffers", List.of("9"), Registry.REG_SZ,
                Map.of("ParamDesc", "Buffers", "Type", "int", "Min", "8", "Max", "64", "Step", "8"), List.of())).kind());
    }

    @Test
    void choicesNeedLabelSingleValueAndEditableType() {
        List<AdapterDriver.Choice> choices = List.of(new AdapterDriver.Choice("0", "Off"), new AdapterDriver.Choice("1", "On"));
        assertEquals(AdapterDriver.Kind.CHOICE, AdapterDriver.describe(property("*EEE", List.of("1"), Registry.REG_SZ,
                Map.of("ParamDesc", "EEE", "Type", "enum"), choices)).kind());
        assertEquals(AdapterDriver.Kind.READ_ONLY, AdapterDriver.describe(property("*EEE", List.of("2"), Registry.REG_SZ,
                Map.of("ParamDesc", "EEE", "Type", "enum"), choices)).kind());
        AdapterDriver.Setting internal = AdapterDriver.describe(property("*IfType", List.of("6"), Registry.REG_DWORD, Map.of(), List.of()));
        assertEquals("*IfType", internal.label());
        assertEquals("Valor interno del controlador.", internal.note());
        // UNA PALABRA CLAVE SIN VALOR GUARDADO SE PUBLICA COMO UNA CADENA VACIA Y NUNCA ES EDITABLE
        AdapterDriver.Setting missing = AdapterDriver.describe(property("NetworkAddress", null, 0,
                Map.of("ParamDesc", "Locally Administered Address", "Type", "edit", "LimitText", "12", "Optional", "1"), List.of()));
        assertEquals(List.of(""), missing.values());
        assertEquals(AdapterDriver.Kind.READ_ONLY, missing.kind());
    }

    @Test
    void registryPropertiesFollowProviderOrderAndFormats() {
        List<Registry.Value> stored = List.of(sz("DriverDesc", "NIC"), binary("DriverDateData"), dword("*IfType", -1),
                new Registry.Value("Timestamp", Registry.REG_QWORD, ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(-2).array()),
                new Registry.Value("Empty", Registry.REG_MULTI_SZ, "\0".getBytes(StandardCharsets.UTF_16LE)),
                new Registry.Value("Pair", Registry.REG_MULTI_SZ, "a\0b\0\0".getBytes(StandardCharsets.UTF_16LE)), sz("*eee", "1"));
        List<AdapterDriver.Parameter> parameters = List.of(
                new AdapterDriver.Parameter("*EEE", List.of(sz("ParamDesc", "EEE"), sz("type", "enum")), List.of(new AdapterDriver.Choice("1", "On"))),
                new AdapterDriver.Parameter("NetworkAddress", List.of(sz("ParamDesc", "Address")), List.of()));
        List<AdapterDriver.Property> properties = AdapterDriver.properties(stored, parameters);
        // REG_BINARY QUEDA FUERA; LAS PALABRAS CLAVE SIN VALOR VAN AL FINAL
        assertEquals(List.of("DriverDesc", "*IfType", "Timestamp", "Empty", "Pair", "*eee", "NetworkAddress"),
                properties.stream().map(AdapterDriver.Property::key).toList());
        assertEquals(List.of("4294967295"), properties.get(1).values());
        assertEquals(List.of("18446744073709551614"), properties.get(2).values());
        assertEquals(List.of(""), properties.get(3).values());
        assertEquals(List.of("a", "b"), properties.get(4).values());
        assertEquals("EEE", properties.get(5).meta().get("paramdesc"));
        assertEquals(1, properties.get(5).choices().size());
        assertNull(properties.get(6).values());
    }

    @Test
    void numericRegistryWritesStayInTheUnsignedRangeTheyAreReadBack() {
        // EL RANGO SE RECHAZA ANTES DE ABRIR EL REGISTRO; LA CLAVE DEL DISPOSITIVO FICTICIO NUNCA SE TOCA
        AdapterDriver.Device device = new AdapterDriver.Device(TARGET, DEVICE, "Ethernet", "{4d36e972-e325-11ce-bfc1-08002be10318}\\9999");
        AdapterDriver.Property dword = property("Value", List.of("1"), Registry.REG_DWORD, Map.of(), List.of());
        AdapterDriver.Property qword = property("Value", List.of("1"), Registry.REG_QWORD, Map.of(), List.of());
        for (String invalid: List.of("-1", "4294967296", "x"))
            assertTrue(assertThrows(IOException.class, () -> AdapterDriver.NATIVE.write(device, dword, invalid)).getMessage().contains("no cabe"));
        for (String invalid: List.of("-1", "18446744073709551616"))
            assertTrue(assertThrows(IOException.class, () -> AdapterDriver.NATIVE.write(device, qword, invalid)).getMessage().contains("no cabe"));
    }

    @Test
    void transactionCommitsVerifiesAndRestarts() {
        Mock mock = new Mock("success");
        AdapterDriver.Result result = AdapterDriver.apply(mock, mock.edit(true));
        assertTrue(result.applied());
        assertFalse(result.restartRequired());
        assertEquals(Map.of("A", "new-a", "B", "new-b"), mock.state);
        assertEquals(1, mock.restarts);
    }

    @Test
    void partialWriteIsRolledBackInReverseOrder() {
        Mock mock = new Mock("partial");
        AdapterDriver.Result result = AdapterDriver.apply(mock, mock.edit(false));
        assertFalse(result.applied());
        assertTrue(result.reverted());
        assertFalse(result.restartRequired());
        assertEquals(Map.of("A", "old-a", "B", "old-b"), mock.state);
        // A Y B NUEVOS, Y SU REVERSION EN ORDEN INVERSO: LA ESCRITURA FALLIDA DE B TAMBIEN SE REVIERTE
        assertEquals(List.of("A=new-a", "B=new-b", "B=old-b", "A=old-a"), mock.writes);
        assertTrue(result.reason().contains("Se restauraron los valores anteriores."));
    }

    @Test
    void failedRollbackDemandsRestartAndReportsIt() {
        Mock mock = new Mock("rollbackFailure");
        AdapterDriver.Result result = AdapterDriver.apply(mock, mock.edit(false));
        assertFalse(result.applied());
        assertFalse(result.reverted());
        assertTrue(result.restartRequired());
        assertEquals(Map.of("A", "new-a", "B", "old-b"), mock.state);
        assertTrue(result.reason().contains("Reversión incompleta"));
    }

    @Test
    void restartFailureRevertsAndRestartsAgain() {
        Mock mock = new Mock("restartFailure");
        AdapterDriver.Result result = AdapterDriver.apply(mock, mock.edit(true));
        assertFalse(result.applied());
        assertTrue(result.reverted());
        assertFalse(result.restartRequired());
        assertEquals(Map.of("A", "old-a", "B", "old-b"), mock.state);
        assertEquals(2, mock.restarts);
    }

    @Test
    void concurrentChangeStopsTheTransaction() {
        Mock mock = new Mock("concurrent");
        AdapterDriver.Result result = AdapterDriver.apply(mock, mock.edit(false));
        assertFalse(result.applied());
        assertTrue(result.reverted());
        assertEquals(Map.of("A", "old-a", "B", "external"), mock.state);
        assertTrue(result.reason().startsWith("El ajuste cambió durante la aplicación: B"));
    }

    @Test
    void pendingRebootKeepsTheChangesAndSaysSo() {
        Mock mock = new Mock("reboot");
        AdapterDriver.Result result = AdapterDriver.apply(mock, mock.edit(true));
        assertTrue(result.applied());
        assertTrue(result.restartRequired());
        assertEquals(Map.of("A", "new-a", "B", "new-b"), mock.state);
    }

    @Test
    void staleValidationNeverWrites() {
        Mock mock = new Mock("success");
        AdapterDriver.Edit stale = new AdapterDriver.Edit(TARGET, DEVICE, List.of(new AdapterDriver.Change("A", List.of("other"), List.of("new-a"))), false);
        AdapterDriver.Result result = AdapterDriver.apply(mock, stale);
        assertFalse(result.applied());
        assertFalse(result.reverted());
        assertTrue(mock.writes.isEmpty());
    }

    @Test
    void liveCaptureMatchesAdvancedPropertiesOfTheActiveAdapter() {
        assumeTrue(Iphlp.available() && NicHardware.available(), "native bindings unavailable");
        Adapter nic = AdapterFacts.capture().primary();
        assumeTrue(nic != null, "no active adapter");
        AdapterDriver.Snapshot snapshot = AdapterDriver.capture(new Adapter.Target(nic.ifIndex(), nic.guid()));
        assumeTrue(!snapshot.deviceId().isBlank(), "active adapter without PnP device");
        // MISMA LISTA, ORDEN Y VALORES QUE PUBLICA Get-NetAdapterAdvancedProperty -AllProperties
        String expected = TestShell.ps("Get-NetAdapterAdvancedProperty -InterfaceDescription '" + nic.description().replace("'", "''")
                + "' -IncludeHidden -AllProperties | ForEach-Object { $_.RegistryKeyword + '=' + (@($_.RegistryValue | ForEach-Object { [string]$_ }) -join ',') }");
        assumeTrue(!expected.isBlank(), "PowerShell reported no advanced properties");
        String actual = String.join("\n", snapshot.settings().stream().map(s -> s.key() + '=' + String.join(",", s.values())).toList());
        assertEquals(expected.strip(), actual.strip());
        assertTrue(snapshot.values().stream().anyMatch(v -> v.section().equals("MSFT_NetAdapter") && v.name().equals("InterfaceIndex")
                && v.value().equals(Integer.toString(nic.ifIndex()))), "the WMI adapter section must belong to the captured interface");
        assertTrue(snapshot.values().stream().anyMatch(v -> v.section().equals("Propiedades PnP")), "PnP properties must be captured");
    }

    // ESTADO EN MEMORIA CON ESCENARIOS DE EXITO, ESCRITURA PARCIAL, REVERSION FALLIDA, REINICIO FALLIDO Y CONCURRENCIA
    private static final class Mock implements AdapterDriver.Backend {
        final Map<String, String> state = new LinkedHashMap<>(Map.of("A", "old-a", "B", "old-b"));
        final List<String> writes = new ArrayList<>();
        final String scenario;
        int restarts, reads;

        Mock(String scenario) {
            this.scenario = scenario;
        }

        AdapterDriver.Edit edit(boolean restart) {
            return new AdapterDriver.Edit(TARGET, DEVICE, List.of(new AdapterDriver.Change("A", List.of("old-a"), List.of("new-a")),
                    new AdapterDriver.Change("B", List.of("old-b"), List.of("new-b"))), restart);
        }

        @Override
        public AdapterDriver.Device device(Adapter.Target target, String deviceId) {
            return new AdapterDriver.Device(TARGET, DEVICE, "Ethernet", "{4d36e972-e325-11ce-bfc1-08002be10318}\\0001");
        }

        @Override
        public List<AdapterDriver.Property> properties(AdapterDriver.Device device) {
            // LA TERCERA LECTURA ES LA GUARDIA DE B: OTRO PROCESO LO CAMBIO DESPUES DE VALIDAR
            if (scenario.equals("concurrent") && ++reads == 3) state.put("B", "external");
            List<AdapterDriver.Property> out = new ArrayList<>();
            for (var entry: state.entrySet())
                out.add(property(entry.getKey(), List.of(entry.getValue()), Registry.REG_SZ, Map.of("ParamDesc", entry.getKey(), "Type", "enum"),
                        List.of(new AdapterDriver.Choice("old-" + entry.getKey().toLowerCase(), "Old"),
                                new AdapterDriver.Choice("new-" + entry.getKey().toLowerCase(), "New"))));
            return out;
        }

        @Override
        public void write(AdapterDriver.Device device, AdapterDriver.Property property, String value) throws IOException {
            writes.add(property.key() + '=' + value);
            if (scenario.equals("rollbackFailure") && property.key().equals("A") && value.equals("old-a")) throw new IOException("rollback rejected");
            state.put(property.key(), value);
            if ((scenario.equals("partial") || scenario.equals("rollbackFailure")) && value.equals("new-b")) throw new IOException("failed after writing");
        }

        @Override
        public boolean restart(AdapterDriver.Device device) throws IOException {
            restarts++;
            if (scenario.equals("restartFailure") && restarts == 1) throw new IOException("restart rejected");
            return !scenario.equals("reboot");
        }
    }

    private static AdapterDriver.Property property(String key, List<String> values, int type, Map<String, String> meta, List<AdapterDriver.Choice> choices) {
        return new AdapterDriver.Property(key, values, type, meta, choices);
    }

    private static Registry.Value sz(String name, String value) {
        return new Registry.Value(name, Registry.REG_SZ, (value + '\0').getBytes(StandardCharsets.UTF_16LE));
    }

    private static Registry.Value dword(String name, int value) {
        return new Registry.Value(name, Registry.REG_DWORD, ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array());
    }

    private static Registry.Value binary(String name) {
        return new Registry.Value(name, Registry.REG_BINARY, new byte[]{1, 2, 3});
    }

    private static AdapterDriver.Snapshot snapshot(AdapterDriver.Setting setting) {
        return new AdapterDriver.Snapshot(TARGET, DEVICE, "Ethernet", 0, List.of(setting), List.of(), List.of());
    }

    private static AdapterDriver.Edit edit(AdapterDriver.Setting setting, String value) {
        return new AdapterDriver.Edit(TARGET, DEVICE, List.of(new AdapterDriver.Change(setting.key(), setting.values(), List.of(value))), false);
    }
}
