package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MetadataRetriesTest {
    @Test
    void hostnameSuccessDoesNotSuppressPrinterRetry() {
        MetadataRetries retries = new MetadataRetries();
        long name = retries.claim("route|device", MetadataRetries.Field.NAME, 0);
        long service = retries.claim("route|device", MetadataRetries.Field.SERVICE, 0);
        assertTrue(name != 0);
        assertTrue(service != 0);
        retries.complete("route|device", MetadataRetries.Field.NAME, name, true, 0);
        retries.complete("route|device", MetadataRetries.Field.SERVICE, service, false, 0);

        assertEquals(0, retries.claim("route|device", MetadataRetries.Field.NAME, 30_000));
        assertTrue(retries.claim("route|device", MetadataRetries.Field.SERVICE, 30_000) != 0);
    }

    @Test
    void failedFieldsBackOffIndependently() {
        MetadataRetries retries = new MetadataRetries();
        long service = retries.claim("route|device", MetadataRetries.Field.SERVICE, 0);
        assertTrue(service != 0);
        retries.complete("route|device", MetadataRetries.Field.SERVICE, service, false, 0);
        assertEquals(0, retries.claim("route|device", MetadataRetries.Field.SERVICE, 29_999));
        assertTrue(retries.claim("route|device", MetadataRetries.Field.NAME, 1) != 0);
        assertTrue(retries.claim("route|device", MetadataRetries.Field.SERVICE, 30_000) != 0);
    }

    @Test
    void lateCompletionCannotFinishAReplacementAttempt() {
        MetadataRetries retries = new MetadataRetries();
        long old = retries.claim("route|device", MetadataRetries.Field.NAME, 0);
        retries.clear();
        long replacement = retries.claim("route|device", MetadataRetries.Field.NAME, 1);
        retries.complete("route|device", MetadataRetries.Field.NAME, old, true, 2);
        assertEquals(0, retries.claim("route|device", MetadataRetries.Field.NAME, 3));
        retries.complete("route|device", MetadataRetries.Field.NAME, replacement, false, 4);
        assertEquals(0, retries.claim("route|device", MetadataRetries.Field.NAME, 5));
    }
}
