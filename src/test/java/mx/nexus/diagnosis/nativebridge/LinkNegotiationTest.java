package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica el enlace negociado de MSFT_NetAdapter y el ajuste *SpeedDuplex contra Get-NetAdapter y su propiedad avanzada. */
@DisplayName("Enlace negociado de los adaptadores (WMI)")
public class LinkNegotiationTest {

    @Test
    @DisplayName("Velocidad y dúplex de cada adaptador conectado coinciden con Get-NetAdapter")
    void speedAndDuplexMatchGetNetAdapter() {
        assumeTrue(System.getProperty("os.name", "").startsWith("Windows"), "WMI only exists on Windows");
        final List<LinkNegotiation.Link> links = LinkNegotiation.read();
        assumeTrue(!links.isEmpty(), "MSFT_NetAdapter returned nothing");
        int checked = 0;
        for (final LinkNegotiation.Link link: links) {
            if (link.mediaConnectState() != 1 || link.speed() <= 0) continue;
            final String shell = TestShell.ps("$a = Get-NetAdapter -InterfaceIndex " + link.ifIndex()
                    + " -ErrorAction SilentlyContinue; [string]$a.Speed + '|' + [string]$a.MediaDuplexState + '|' + [string]$a.FullDuplex").trim();
            assumeTrue(shell.contains("|"), "Get-NetAdapter returned nothing for " + link.name());
            final String[] parts = shell.split("\\|", -1);
            assertEquals(Long.parseLong(parts[0]), link.speed(), link.name());
            final int expected = !parts[1].isBlank() && !"0".equals(parts[1]) ? Integer.parseInt(parts[1])
                    : "True".equalsIgnoreCase(parts[2]) ? LinkNegotiation.DUPLEX_FULL : "False".equalsIgnoreCase(parts[2])
                    ? LinkNegotiation.DUPLEX_HALF : LinkNegotiation.DUPLEX_UNKNOWN;
            assertEquals(expected, link.duplex(), link.name());
            assertFalse(link.guid().isBlank());
            checked++;
        }
        assumeTrue(checked > 0, "no connected adapter with a link speed");
    }

    @Test
    @DisplayName("El *SpeedDuplex configurado coincide con Get-NetAdapterAdvancedProperty")
    void speedDuplexMatchesAdvancedProperty() {
        assumeTrue(System.getProperty("os.name", "").startsWith("Windows"), "WMI only exists on Windows");
        int checked = 0;
        for (final LinkNegotiation.Link link: LinkNegotiation.read()) {
            if (link.speedDuplex() == null) continue;
            final String shell = TestShell.ps("$p = Get-NetAdapterAdvancedProperty -Name '" + link.name().replace("'", "''")
                    + "' -RegistryKeyword '*SpeedDuplex' -ErrorAction SilentlyContinue; "
                    + "($p.RegistryValue -join ',') + '|' + ($p.ValidRegistryValues -join ',')").trim();
            assumeTrue(shell.contains("|"), "advanced property unreadable for " + link.name());
            final String[] parts = shell.split("\\|", -1);
            assertEquals(parts[0], link.speedDuplex().value(), link.name());
            assertEquals(parts[1], String.join(",", link.speedDuplex().values()), link.name());
            assertEquals(link.speedDuplex().values().size(), link.speedDuplex().displays().size());
            checked++;
        }
        assumeTrue(checked > 0, "no adapter publishes *SpeedDuplex");
    }
}
