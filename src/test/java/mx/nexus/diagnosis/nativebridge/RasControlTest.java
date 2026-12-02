package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import mx.nexus.diagnosis.data.VpnEntry;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifica la agenda RAS: el protocolo que se deduce de la estrategia VPN, el tamaño de RASENTRYW que pide Windows, los
 * textos de error y la lectura de las entradas contra Get-VpnConnection. Ninguna prueba marca, crea ni borra entradas.
 */
@DisplayName("Agenda y marcado RAS")
public class RasControlTest {
    @Nested
    @DisplayName("Valores puros")
    class Pure {
        @Test
        @DisplayName("Cada estrategia VPN se reduce a su protocolo principal")
        void strategyMapsToProtocol() {
            assertEquals(VpnEntry.Protocol.AUTOMATIC, Ras.protocol(0));
            assertEquals(VpnEntry.Protocol.PPTP, Ras.protocol(1));
            assertEquals(VpnEntry.Protocol.L2TP, Ras.protocol(3));
            assertEquals(VpnEntry.Protocol.L2TP, Ras.protocol(4));
            assertEquals(VpnEntry.Protocol.SSTP, Ras.protocol(5));
            assertEquals(VpnEntry.Protocol.IKEV2, Ras.protocol(7));
            assertEquals(VpnEntry.Protocol.IKEV2, Ras.protocol(14));
            assertEquals(VpnEntry.Protocol.AUTOMATIC, Ras.protocol(15));
            assertEquals(VpnEntry.Protocol.OTHER, Ras.protocol(9));
        }
    }

    @Nested
    @DisplayName("Lectura en este equipo")
    class Live {
        @Test
        @DisplayName("Windows pide el RASENTRYW de 6724 bytes que define el SDK")
        void windowsAsksForTheSdkEntrySize() throws Throwable {
            assumeTrue(Ras.controllable(), "rasapi32 control unavailable");
            try (Arena arena = Arena.ofConfined()) {
                assertEquals(Ras.ENTRY_SIZE, Ras.entrySize(arena));
            }
        }

        @Test
        @DisplayName("Las entradas coinciden con Get-VpnConnection del usuario y de todos los usuarios")
        void entriesMatchPowerShell() throws IOException {
            assumeTrue(Ras.controllable(), "rasapi32 control unavailable");
            List<VpnEntry> entries = Ras.entries();
            String user = TestShell.ps("Get-VpnConnection | ForEach-Object { $_.Name + '|' + $_.ServerAddress + '|' + $_.TunnelType }");
            String all = TestShell.ps("Get-VpnConnection -AllUserConnection | ForEach-Object { $_.Name + '|' + $_.ServerAddress + '|' + $_.TunnelType }");
            for (VpnEntry entry: entries) {
                if (entry.kind() != VpnEntry.Kind.VPN) continue;
                String row = entry.name() + '|' + entry.server() + '|';
                assertTrue((entry.allUsers() ? all : user).contains(row), row + " not in " + (entry.allUsers() ? all : user));
                assertFalse(entry.phonebook().isBlank());
                assertTrue(entry.device().isEmpty() || entry.device().contains("("), entry.device());
            }
            for (String line: (user + all).split("\\R")) {
                if (line.isBlank()) continue;
                String name = line.substring(0, line.indexOf('|'));
                assertTrue(entries.stream().anyMatch(entry -> entry.name().equals(name)), name);
            }
        }

        @Test
        @DisplayName("El nombre de una entrada existente choca y uno nuevo es válido")
        void validationSeesExistingNames() throws IOException {
            assumeTrue(Ras.controllable(), "rasapi32 control unavailable");
            List<VpnEntry> entries = Ras.entries();
            assertEquals(0, Ras.validate(null, "nexus-prueba-inexistente-7f3a"));
            assumeTrue(!entries.isEmpty(), "no phonebook entries");
            assertEquals(Ras.ERROR_ALREADY_EXISTS, Ras.validate(entries.getFirst().phonebook(), entries.getFirst().name()));
        }

        @Test
        @DisplayName("Colgar una VPN sin conexión responde que no existe, sin tocar nada")
        void hangingUpNothingIsReported() {
            assumeTrue(Ras.controllable(), "rasapi32 control unavailable");
            assertEquals(Ras.ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, Ras.hangUp(null, "nexus-prueba-inexistente-7f3a", 0));
            assertEquals(Ras.ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, Ras.hangUp(Ras.allUsersPhonebook(), "nexus-prueba-inexistente-7f3a", 0));
        }

        @Test
        @DisplayName("Marcar una entrada inexistente se rechaza al leer sus propiedades, antes de llamar a RasDialW")
        void dialingAMissingEntryNeverDials() {
            assumeTrue(Ras.controllable(), "rasapi32 control unavailable");
            assertEquals(Ras.ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, Ras.dial(null, "nexus-prueba-inexistente-7f3a", null, null, null, 5_000));
        }

        @Test
        @DisplayName("Los códigos RAS y del sistema tienen texto de Windows")
        void errorCodesHaveText() {
            assumeTrue(Ras.controllable(), "rasapi32 control unavailable");
            assertTrue(Ras.errorText(691).contains("691"), Ras.errorText(691));
            assertFalse(Ras.errorText(691).startsWith("Windows devolvió"));
            assertTrue(Ras.errorText(5).contains("5"));
        }
    }
}
