package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class JsonTest {
    @ParameterizedTest
    @ValueSource(strings = {"+1", "01", "-01", ".5", "1.", "1.e2", "1e", "1e+", "--1", "1e999"})
    void rejectsInvalidNumbers(String number) {
        assertNull(Json.object("{\"value\":" + number + "}"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "-0", "123", "-123", "1.5", "-0.5", "1e2", "1E-2", "1e+2"})
    void acceptsValidNumbers(String number) {
        assertNotNull(Json.object("{\"value\":" + number + "}"));
    }

    @Test
    void rejectsRawControlCharactersAndInvalidUnicodeEscapes() {
        for (char control = 0; control < 32; control++) {
            assertNull(Json.object("{\"value\":\"a" + control + "b\"}"));
        }
        assertNull(Json.object("{\"value\":\"\\u+123\"}"));
        assertNull(Json.object("{\"value\":\"\\u-123\"}"));
    }

    @Test
    void retainsIntegerPrecisionAndEscapedControls() {
        assertEquals(Long.MAX_VALUE, Json.object("{\"value\":9223372036854775807}").get("value"));
        StringBuilder controls = new StringBuilder();
        for (char control = 0; control < 32; control++) controls.append(control);
        Map<String, Object> value = Map.of("value", controls + "é\\\"");
        assertEquals(value, Json.object(Json.write(value)));
    }
}
