package com.nexus.diagnosis.net;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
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

    @Test
    void ifStatsCountersMatchNetAdapterStatistics() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        Iphlp.Adapter act = activeAdapter();
        assumeTrue(act != null, "no active adapter with an IPv4 gateway");
        Iphlp.IfStats st = null;
        for (Iphlp.IfStats s: Iphlp.ifStats()) if (s.ifIndex() == act.ifIndex()) st = s;
        assertNotNull(st, "GetIfTable2 must report the active interface " + act.ifIndex());

        // VELOCIDAD DE ENLACE: TransmitLinkSpeed DEBE IGUALAR Get-NetAdapter Speed (bps) — VALIDA EL OFFSET @1192
        long psSpeed = Shell.firstLong(Shell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex() + ").Speed"));
        assumeTrue(psSpeed > 0, "PowerShell reported no link speed");
        assertEquals(psSpeed, st.txSpeed(), "TransmitLinkSpeed must match Get-NetAdapter Speed");

        // OCTETOS: MONOTONOS Y CERCA DE Get-NetAdapterStatistics (DERIVA POR EL TRAFICO ENTRE LECTURAS)
        long psRx = Shell.firstLong(Shell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex() + " | Get-NetAdapterStatistics).ReceivedBytes"));
        long psTx = Shell.firstLong(Shell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex() + " | Get-NetAdapterStatistics).SentBytes"));
        assumeTrue(psRx > 0 && psTx > 0, "PowerShell reported no traffic on the active NIC");
        assertTrue(st.inOctets() > 0, "InOctets must be positive on an active NIC: " + st.inOctets());
        assertTrue(Math.abs(psRx - st.inOctets()) <= Math.max(50_000_000L, psRx / 5),
                "InOctets " + st.inOctets() + " must be within drift of ReceivedBytes " + psRx);
        assertTrue(Math.abs(psTx - st.outOctets()) <= Math.max(50_000_000L, psTx / 5),
                "OutOctets " + st.outOctets() + " must be within drift of SentBytes " + psTx);
    }

    private static Iphlp.Adapter activeAdapter() {
        for (Iphlp.Adapter a: Iphlp.adapters()) {
            if (a.up() && a.gatewayV4() != null && !a.gatewayV4().isBlank() && !a.unicastV4().isEmpty()) return a;
        }
        return null;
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
