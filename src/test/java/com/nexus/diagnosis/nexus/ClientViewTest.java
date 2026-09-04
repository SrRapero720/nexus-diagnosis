package com.nexus.diagnosis.nexus;

import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Verifica el resumen visible de la direccion IPv6 asignada al cliente Nexus. */
class ClientViewTest {

    @Test
    void globalAddressDistinguishesPersistentAndTemporaryAssignments() {
        Assignment persistent = assignment("2001:4860::10", false);
        Assignment temporary = assignment("2001:4860::20", true);
        Assignment absent = assignment("", false);

        assertEquals("2001:4860::10/64", ClientView.globalAddress(persistent));
        assertEquals("2001:4860::20/64 · temporal", ClientView.globalAddress(temporary));
        assertEquals("—", ClientView.globalAddress(absent));
    }

    private static Assignment assignment(String global, boolean temporary) {
        return new Assignment(UUID.randomUUID(), 1, "cliente", "192.168.1.20", 24, "192.168.1.1",
                "fe80::20", global, global.isBlank() ? 0 : 64, temporary, List.of(), List.of());
    }
}
