package mx.nexus.diagnosis.nativebridge;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// ESCRITURA, ENUMERACION Y BORRADO SOLO BAJO HKCU\Software\NexusDiagnosisTest, QUE SE ELIMINA AL TERMINAR.
class RegistryTest {
    private static final String ROOT = "Software\\NexusDiagnosisTest", KEY = ROOT + "\\Registry";

    @AfterEach
    void cleanup() throws Exception {
        Registry.delete(Registry.HKCU, ROOT);
        assertNull(Registry.keys(Registry.HKCU, ROOT));
    }

    @Test
    void writesEnumeratesAndDecodesValues() throws Exception {
        assumeTrue(Registry.available(), "advapi32 binding unavailable");
        Registry.put(Registry.HKCU, KEY, "Text", "Diagnóstico ñ");
        Registry.put(Registry.HKCU, KEY, "Number", -2);
        Registry.write(Registry.HKCU, KEY, "List", Registry.REG_MULTI_SZ, "a\0b\0\0".getBytes(StandardCharsets.UTF_16LE));
        Registry.put(Registry.HKCU, KEY + "\\Child", "Inner", 1);
        List<Registry.Value> values = Registry.values(Registry.HKCU, KEY);
        assertEquals(List.of("Text", "Number", "List"), values.stream().map(Registry.Value::name).toList());
        assertEquals(List.of("Diagnóstico ñ"), values.get(0).strings());
        assertEquals(4294967294L, values.get(1).number());
        assertEquals(List.of("a", "b"), values.get(2).strings());
        assertEquals("Diagnóstico ñ", Registry.sz(Registry.HKCU, KEY, "Text"));
        assertEquals(-2, Registry.dword(Registry.HKCU, KEY, "Number"));
        assertEquals(List.of("Child"), Registry.keys(Registry.HKCU, KEY));
    }

    @Test
    void deleteRemovesTheWholeTreeLikeNewItemForce() throws Exception {
        assumeTrue(Registry.available(), "advapi32 binding unavailable");
        Registry.put(Registry.HKCU, KEY, "Stale", 1);
        Registry.put(Registry.HKCU, KEY + "\\Sub", "Inner", 1);
        Registry.delete(Registry.HKCU, KEY);
        assertNull(Registry.values(Registry.HKCU, KEY));
        // BORRAR UNA CLAVE INEXISTENTE NO ES UN ERROR
        Registry.delete(Registry.HKCU, KEY);
        Registry.put(Registry.HKCU, KEY, "Fresh", "1");
        assertEquals(List.of("Fresh"), Registry.values(Registry.HKCU, KEY).stream().map(Registry.Value::name).toList());
    }

    @Test
    void writingRequiresAnExistingKey() {
        assumeTrue(Registry.available(), "advapi32 binding unavailable");
        assertThrows(Exception.class, () -> Registry.write(Registry.HKCU, ROOT + "\\Missing", "Value", Registry.REG_SZ, new byte[2]));
    }
}
