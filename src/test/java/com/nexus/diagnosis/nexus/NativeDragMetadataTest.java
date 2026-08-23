package com.nexus.diagnosis.nexus;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NativeDragMetadataTest {
    @Test
    void windowsDragCallbacksStayReachableThroughJni() throws Exception {
        String path = "/META-INF/native-image/nexus-manual/jni-config.json";
        try (InputStream in = NativeDragMetadataTest.class.getResourceAsStream(path)) {
            assertNotNull(in, path);
            String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            int start = json.indexOf("\"name\": \"com.sun.glass.ui.win.WinDnDClipboard\"");
            assertTrue(start >= 0, "WinDnDClipboard metadata missing");
            int end = json.indexOf("\n  }", start);
            assertTrue(end > start, "WinDnDClipboard metadata is malformed");
            String entry = json.substring(start, end);
            String compact = entry.replaceAll("\\s+", "");
            assertTrue(compact.contains("\"name\":\"getInstance\",\"parameterTypes\":[]"));
            assertTrue(compact.contains("\"name\":\"getDragButton\",\"parameterTypes\":[]"));
            assertTrue(compact.contains("\"name\":\"setDragButton\",\"parameterTypes\":[\"int\"]"));
            assertTrue(compact.contains("\"name\":\"setSourceSupportedActions\",\"parameterTypes\":[\"int\"]"));
        }
    }
}
