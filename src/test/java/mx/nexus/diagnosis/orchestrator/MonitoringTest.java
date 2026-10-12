package mx.nexus.diagnosis.orchestrator;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MonitoringTest {
    @Test
    void returningToTheSameAddressesCannotReviveAnEarlierCallback() {
        AtomicReference<Monitoring.TopologySource> current = new AtomicReference<>(new Monitoring.TopologySource("adapter A", 1));
        Monitoring.TopologySource captured = current.get();
        BooleanSupplier delayedCallback = () -> current.get() == captured;
        assertTrue(delayedCallback.getAsBoolean());
        current.set(current.get().next("adapter A"));
        assertTrue(delayedCallback.getAsBoolean());
        current.set(current.get().next("adapter B"));
        assertFalse(delayedCallback.getAsBoolean());
        current.set(current.get().next("adapter A"));
        assertEquals("adapter A", current.get().key());
        assertEquals(3, current.get().generation());
        assertFalse(delayedCallback.getAsBoolean());
    }
}
