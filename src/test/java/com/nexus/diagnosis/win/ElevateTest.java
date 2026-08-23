package com.nexus.diagnosis.win;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import com.nexus.diagnosis.net.HelperPipe;

/**
 * Pruebas del lanzador de elevacion SIN disparar jamas un UAC real. Bajo pruebas (no imagen nativa y sin
 * {@code -Dnexus.dev.elevate}) {@code launch} debe devolver {@code UNAVAILABLE_IN_DEV} ANTES de cualquier
 * llamada nativa, y el tamano calculado de SHELLEXECUTEINFOW debe coincidir con el {@code cbSize} que se fija.
 */
class ElevateTest {

    @Test
    void launchIsUnavailableInDevWithoutFiringAnything() {
        // ESTE JVM NO ES UNA IMAGEN NATIVA Y NO SE PASA -Dnexus.dev.elevate: NO SE LANZA NI SE ELEVA NADA
        assumeTrue(Elevate.available(), "shell32 not bound (non-Windows?)");
        Elevate.Result r = Elevate.launch("0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210");
        assertSame(Elevate.State.UNAVAILABLE_IN_DEV, r.state(),
                "dev without the explicit property must not reach ShellExecuteExW");
        assertEquals(0, r.pid());
        assertEquals(0, r.process());
    }

    @Test
    void shellExecuteInfoSizeMatchesCbSize() {
        // cbSize SE FIJA AL byteSize DEL LAYOUT DERIVADO DEL ORDEN DE CAMPOS DEL SDK; UN cbSize MAL FALLA VISIBLEMENTE
        assertEquals(112, Elevate.SEI_SIZE, "SHELLEXECUTEINFOW x64 is 112 bytes");
        assertTrue(HelperPipe.SA_SIZE == 24, "SECURITY_ATTRIBUTES x64 is 24 bytes");
    }
}
