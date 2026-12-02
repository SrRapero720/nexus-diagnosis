package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import mx.nexus.diagnosis.data.AdapterBinding;
import mx.nexus.diagnosis.data.BluetoothPan;
import mx.nexus.diagnosis.data.NetProfile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifica las lecturas CIM de adaptadores y perfiles contra los cmdlets de PowerShell que usan las mismas clases:
 * perfiles de conexión, componentes enlazados y adaptadores PAN. Ninguna prueba habilita, deshabilita ni cambia nada.
 */
@DisplayName("Adaptadores y perfiles por CIM")
public class NetAdaptersTest {
    @Nested
    @DisplayName("WQL")
    class Wql {
        @Test
        @DisplayName("El literal WQL escapa la barra inversa y la comilla")
        void literalsAreEscaped() {
            assertEquals("Eth 10Gbps", NetAdapters.wql("Eth 10Gbps"));
            assertEquals("O\\'Brien \\\\ Red", NetAdapters.wql("O'Brien \\ Red"));
        }
    }

    @Nested
    @DisplayName("Lectura en este equipo")
    class Live {
        @Test
        @DisplayName("Los perfiles coinciden con Get-NetConnectionProfile")
        void profilesMatchPowerShell() throws IOException {
            String expected = TestShell.ps("Get-NetConnectionProfile | ForEach-Object { '' + $_.InterfaceIndex + '|' + [int]$_.NetworkCategory }");
            assumeTrue(!expected.isBlank(), "no connection profile");
            List<NetProfile> profiles = NetAdapters.profiles();
            assertEquals(expected.strip().lines().count(), profiles.size());
            for (NetProfile profile: profiles)
                assertTrue(expected.contains(profile.ifIndex() + "|" + profile.category().ordinal()), profile.toString());
        }

        @Test
        @DisplayName("Los componentes enlazados del adaptador principal coinciden con Get-NetAdapterBinding")
        void bindingsMatchPowerShell() throws IOException {
            String alias = TestShell.ps("(Get-NetConnectionProfile | Select-Object -First 1).InterfaceAlias").strip();
            assumeTrue(!alias.isEmpty(), "no connected adapter");
            String expected = TestShell.ps("Get-NetAdapterBinding -Name '" + alias.replace("'", "''")
                    + "' -IncludeHidden | ForEach-Object { $_.ComponentID + '|' + $_.Enabled }");
            List<AdapterBinding> bindings = NetAdapters.bindings(alias);
            assertTrue(bindings.stream().anyMatch(binding -> binding.componentId().equals("ms_tcpip")), bindings.toString());
            for (AdapterBinding binding: bindings)
                assertTrue(expected.toLowerCase(Locale.ROOT).contains((binding.componentId() + "|" + binding.enabled()).toLowerCase(Locale.ROOT)), binding.toString());
        }

        @Test
        @DisplayName("Los adaptadores PAN coinciden con los Bluetooth de Get-NetAdapter")
        void panLinksMatchPowerShell() throws IOException {
            String expected = TestShell.ps("Get-NetAdapter -IncludeHidden | Where-Object NdisPhysicalMedium -eq 10 | ForEach-Object { $_.ifIndex }");
            List<BluetoothPan.Link> links = NetAdapters.panLinks();
            assertEquals(expected.strip().lines().filter(line -> !line.isBlank()).count(), links.size());
            for (BluetoothPan.Link link: links) assertTrue(expected.contains(Integer.toString(link.ifIndex())), link.toString());
        }
    }
}
