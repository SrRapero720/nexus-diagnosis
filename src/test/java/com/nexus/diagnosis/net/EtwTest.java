package com.nexus.diagnosis.net;

import java.lang.foreign.Linker;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.reflect.Field;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pruebas de la sonda de capacidad ETW: la respuesta debe ser coherente con el estado de elevacion actual, y
 * la clase NO debe enlazar ninguna API nativa (ni de control de trazas). Lo segundo se comprueba por superficie
 * de API (la clase no declara ningun handle nativo), no inspeccionando sesiones vivas.
 */
class EtwTest {

    @Test
    void capabilityIsCoherentWithElevation() {
        Etw.EtwCapability cap = Etw.probe();
        assertNotNull(cap.reason(), "reason must never be null");
        if (cap.available()) {
            // DISPONIBLE IMPLICA ELEVADO O MIEMBRO DE Performance Log Users
            assertTrue(Privilege.elevated() || Privilege.memberOf("S-1-5-32-559"),
                    "ETW available must imply elevation or Performance Log Users membership");
        } else {
            assertFalse(Privilege.elevated(), "a non-available capability cannot come from an elevated process");
        }
    }

    @Test
    void bindsNoNativeTraceControlApis() {
        // SUPERFICIE DE API: Etw NO DECLARA NINGUN HANDLE/LINKER/LOOKUP NATIVO, LUEGO NO ENLAZA StartTrace/ControlTrace/EnableTrace
        for (Field f: Etw.class.getDeclaredFields()) {
            Class<?> t = f.getType();
            assertFalse(t == MethodHandle.class || t == Linker.class || t == SymbolLookup.class,
                    "Etw must bind no native APIs, but declares a " + t.getSimpleName() + " field: " + f.getName());
        }
    }
}
