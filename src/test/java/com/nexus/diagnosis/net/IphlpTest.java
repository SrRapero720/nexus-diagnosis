package com.nexus.diagnosis.net;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Pruebas de humo del binding Iphlp contra la maquina real: valida el layout por el campo Length y
 * cruza puerta de enlace, DNS y vecinos contra PowerShell. Se saltan si el binding no esta disponible.
 */
class IphlpTest {

    @Test
    void layoutSizeMatchesRuntimeLength() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        long runtime = Iphlp.adapterLengthField();
        assumeTrue(runtime > 0, "no adapters reported");
        assertEquals(Iphlp.ADAPTER_SIZEOF, runtime,
                "computed IP_ADAPTER_ADDRESSES sizeof must equal Windows' own Length field");
    }

    @Test
    void gatewayV4MatchesRoutePrint() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        String iphlpGw = primaryGatewayV4();
        assumeTrue(iphlpGw != null, "no adapter with an IPv4 gateway");
        String psGw = ps("(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop").trim();
        assumeTrue(!psGw.isBlank(), "PowerShell reported no default route");
        assertEquals(psGw, iphlpGw, "Iphlp default gateway must match Get-NetRoute NextHop");
    }

    @Test
    void dnsServerAppearsInDnsClient() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        List<String> iphlpDns = new ArrayList<>();
        for (Iphlp.Adapter a: Iphlp.adapters()) if (a.up()) iphlpDns.addAll(a.dnsV4());
        assumeTrue(!iphlpDns.isEmpty(), "Iphlp reported no IPv4 DNS servers");
        String ps = ps("(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses");
        boolean match = false;
        for (String dns: iphlpDns) if (ps.contains(dns)) match = true;
        assertTrue(match, "at least one Iphlp DNS server must appear in Get-DnsClientServerAddress: " + iphlpDns);
    }

    @Test
    void neighborTableIsNonEmptyAndMacsWellFormed() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        List<Iphlp.Neighbor> neighbors = Iphlp.neighbors();
        assumeTrue(!neighbors.isEmpty(), "neighbor cache empty on this machine (skipped)");
        for (Iphlp.Neighbor n: neighbors) {
            assertTrue(n.mac().matches("([0-9A-F]{2}:){5}[0-9A-F]{2}"), "malformed MAC: " + n.mac());
            assertFalse(n.mac().startsWith("33:33") || n.mac().startsWith("01:00:5E"), "multicast leaked: " + n.mac());
        }
    }

    private static String primaryGatewayV4() {
        for (Iphlp.Adapter a: Iphlp.adapters()) {
            if (a.up() && a.gatewayV4() != null && !a.gatewayV4().isBlank()) return a.gatewayV4();
        }
        return null;
    }

    // EJECUTA UN COMANDO POWERSHELL Y DEVUELVE SU STDOUT (SOLO EN PRUEBAS, NUNCA EN CODIGO PRINCIPAL)
    private static String ps(String command) {
        StringBuilder out = new StringBuilder();
        try {
            Process p = new ProcessBuilder("powershell", "-NoProfile", "-Command", command)
                    .redirectErrorStream(true).start();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) out.append(line).append('\n');
            }
            p.waitFor();
        } catch (Exception e) {
            return "";
        }
        return out.toString();
    }
}
