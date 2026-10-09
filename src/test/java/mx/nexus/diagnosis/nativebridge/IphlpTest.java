package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

import mx.nexus.diagnosis.backend.result.IphlpAdapter;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import mx.nexus.diagnosis.backend.AdapterFacts;
import mx.nexus.diagnosis.backend.NetConfig;

// PRUEBAS DE HUMO DEL BINDING IPHLP CONTRA LA MAQUINA REAL: VALIDA EL LAYOUT POR EL CAMPO LENGTH Y CRUZA PUERTA DE
// ENLACE, DNS Y VECINOS CONTRA POWERSHELL. SE SALTAN SI EL BINDING NO ESTA DISPONIBLE.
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
    void everyRealAdapterHasGuidThatValidates() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        List<IphlpAdapter> adapters = Iphlp.adapters();
        assumeTrue(!adapters.isEmpty(), "no adapters reported");
        boolean any = false;
        for (IphlpAdapter a: adapters) {
            if (a.ifIndex() <= 0) continue;
            any = true;
            assertNotNull(a.guid(), "adapter " + a.friendly() + " must expose an AdapterName GUID");
            assertTrue(NetConfig.validGuid(a.guid()),
                    "adapter " + a.friendly() + " GUID must pass NetConfig.validGuid: '" + a.guid() + "'");
        }
        assumeTrue(any, "no adapter with ifIndex > 0");
    }

    @Test
    void gatewayV4MatchesRoutePrint() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null && primary.gatewayV4() != null && !primary.gatewayV4().isBlank(),
                "no active adapter with an IPv4 gateway");
        String iphlpGw = primary.gatewayV4();
        String psGw = ps("(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex " + primary.ifIndex()
                + " | Sort-Object RouteMetric | Select-Object -First 1).NextHop").trim();
        assumeTrue(!psGw.isBlank(), "PowerShell reported no default route");
        assertEquals(psGw, iphlpGw, "Iphlp default gateway must match Get-NetRoute NextHop");
    }

    @Test
    void pathTableRetainsSourceDestinationInterfaceAndPmtu() throws Exception {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        IphlpAdapter active = activeAdapter();
        assumeTrue(active != null, "no active adapter with an IPv4 gateway");
        InetAddress target = InetAddress.getByName("1.1.1.1");
        IcmpEcho.probe(target, 128, 2_000);
        Iphlp.PathSnapshot snapshot = Iphlp.pathSnapshot();
        assertTrue(snapshot.ok(), "GetIpPathTable must distinguish success from an empty cache");
        Iphlp.IpPath path = snapshot.paths().stream()
                .filter(value -> value.ifIndex() == active.ifIndex() && "1.1.1.1".equals(value.destination()))
                .findFirst().orElse(null);
        assumeTrue(path != null, "Windows did not retain the public ICMP destination in its path cache");
        assertTrue(active.unicastV4().stream().anyMatch(address -> address.ip().equals(path.source())),
                "MIB_IPPATH_ROW source must belong to the reported interface: " + path);
        assertTrue(path.pathMtu() >= 576 && path.pathMtu() <= 65_535, "invalid PathMtu layout: " + path);
        assertFalse(path.nextHop().isBlank(), "the public path must retain its current next hop");
    }

    @Test
    void dnsServerAppearsInDnsClient() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        List<String> iphlpDns = new ArrayList<>();
        for (IphlpAdapter a: Iphlp.adapters()) if (a.up()) iphlpDns.addAll(a.dnsV4());
        assumeTrue(!iphlpDns.isEmpty(), "Iphlp reported no IPv4 DNS servers");
        String ps = ps("(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses");
        boolean match = false;
        for (String dns: iphlpDns) if (ps.contains(dns)) match = true;
        assertTrue(match, "at least one Iphlp DNS server must appear in Get-DnsClientServerAddress: " + iphlpDns);
    }

    @Test
    void neighborTableIsNonEmptyAndMacsWellFormed() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        Iphlp.NeighborSnapshot snapshot = Iphlp.neighborSnapshot();
        assertTrue(snapshot.ok(), "GetIpNetTable2 must distinguish success from an empty table");
        List<Iphlp.Neighbor> neighbors = snapshot.neighbors();
        assumeTrue(!neighbors.isEmpty(), "neighbor cache empty on this machine (skipped)");
        for (Iphlp.Neighbor n: neighbors) {
            assertTrue(n.ifIndex() > 0, "neighbor must retain its interface index");
            assertTrue(n.mac().matches("([0-9A-F]{2}:){5}[0-9A-F]{2}"), "malformed MAC: " + n.mac());
            assertFalse(n.mac().startsWith("33:33") || n.mac().startsWith("01:00:5E"), "multicast leaked: " + n.mac());
        }
    }

    @Test
    void ifStatsCountersMatchNetAdapterStatistics() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        IphlpAdapter act = activeAdapter();
        assumeTrue(act != null, "no active adapter with an IPv4 gateway");
        Iphlp.IfStats st = null;
        for (Iphlp.IfStats s: Iphlp.ifStats()) if (s.ifIndex() == act.ifIndex()) st = s;
        assertNotNull(st, "GetIfTable2 must report the active interface " + act.ifIndex());

        // VELOCIDAD DE ENLACE: TransmitLinkSpeed DEBE IGUALAR Get-NetAdapter Speed (bps) — VALIDA EL OFFSET @1192
        long psSpeed = TestShell.firstLong(TestShell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex() + ").Speed"));
        assumeTrue(psSpeed > 0, "PowerShell reported no link speed");
        assertEquals(psSpeed, st.txSpeed(), "TransmitLinkSpeed must match Get-NetAdapter Speed");

        // OCTETOS: MONOTONOS Y CERCA DE Get-NetAdapterStatistics (DERIVA POR EL TRAFICO ENTRE LECTURAS)
        long psRx = TestShell.firstLong(TestShell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex() + " | Get-NetAdapterStatistics).ReceivedBytes"));
        long psTx = TestShell.firstLong(TestShell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex() + " | Get-NetAdapterStatistics).SentBytes"));
        assumeTrue(psRx > 0 && psTx > 0, "PowerShell reported no traffic on the active NIC");
        assertTrue(st.inOctets() > 0, "InOctets must be positive on an active NIC: " + st.inOctets());
        assertTrue(Math.abs(psRx - st.inOctets()) <= Math.max(50_000_000L, psRx / 5),
                "InOctets " + st.inOctets() + " must be within drift of ReceivedBytes " + psRx);
        assertTrue(Math.abs(psTx - st.outOctets()) <= Math.max(50_000_000L, psTx / 5),
                "OutOctets " + st.outOctets() + " must be within drift of SentBytes " + psTx);

        long rxBroadcast = TestShell.firstLong(TestShell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex()
                + " | Get-NetAdapterStatistics).ReceivedBroadcastBytes"));
        long rxMulticast = TestShell.firstLong(TestShell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex()
                + " | Get-NetAdapterStatistics).ReceivedMulticastBytes"));
        long rxBroadcastPackets = TestShell.firstLong(TestShell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex()
                + " | Get-NetAdapterStatistics).ReceivedBroadcastPackets"));
        long rxMulticastPackets = TestShell.firstLong(TestShell.ps("(Get-NetAdapter -InterfaceIndex " + act.ifIndex()
                + " | Get-NetAdapterStatistics).ReceivedMulticastPackets"));
        assertTrue(Math.abs(rxBroadcast - st.inBroadcastOctets()) <= 1_000_000L,
                "InBroadcastOctets must match Get-NetAdapterStatistics");
        assertTrue(Math.abs(rxMulticast - st.inMulticastOctets()) <= 1_000_000L,
                "InMulticastOctets must match Get-NetAdapterStatistics");
        assertTrue(Math.abs(rxBroadcastPackets + rxMulticastPackets - st.inNUcastPkts()) <= 1_000L,
                "InNUcastPkts must equal broadcast plus multicast packets within sampling drift");
    }

    @Test
    void dadStateAndTransmitsMatchTheActiveIpv4Interface() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        IphlpAdapter active = activeAdapter();
        assumeTrue(active != null, "no active adapter with an IPv4 gateway");
        int dad = -1, retransmit = -1;
        for (Iphlp.IfRow row: Iphlp.interfaces())
            if (row.family() == 2 && row.ifIndex() == active.ifIndex()) {
                dad = row.dadTransmits();
                retransmit = row.retransmitTimeMs();
            }
        long expected = TestShell.firstLong(TestShell.ps("(Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex "
                + active.ifIndex() + ").DadTransmits"));
        assertEquals(expected, dad, "DadTransmits offset must match Get-NetIPInterface");
        long expectedRetransmit = TestShell.firstLong(TestShell.ps("(Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex "
                + active.ifIndex() + ").RetransmitTime"));
        assertEquals(expectedRetransmit, retransmit, "RetransmitTime offset must match Get-NetIPInterface");
        for (var address: active.unicastV4()) {
            assertTrue(address.dadState() >= 0 && address.dadState() <= 4, "DAD state outside NL_DAD_STATE");
            assertFalse(address.duplicate(), "the active test adapter must not already have a duplicate IPv4");
        }
    }

    @Test
    void ipv6PrefixAndSuffixOriginsMatchPowerShell() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        IphlpAdapter active = activeAdapter();
        assumeTrue(active != null, "no active adapter");
        var address = active.unicastV6().stream()
                .filter(value -> mx.nexus.diagnosis.backend.IpTools.isGlobalV6(value.ip())).findFirst().orElse(null);
        assumeTrue(address != null, "no global IPv6 on the active adapter");
        int ifIndex = active.ipv6IfIndex() > 0 ? active.ipv6IfIndex() : active.ifIndex();
        String command = "$a=Get-NetIPAddress -AddressFamily IPv6 -InterfaceIndex " + ifIndex
                + " | Where-Object IPAddress -eq '" + address.ip() + "'; "
                + "Write-Output ($a.PrefixOrigin.ToString() + '|' + $a.SuffixOrigin.ToString())";
        String reported = ps(command).trim();
        assumeTrue(reported.contains("|"), "PowerShell did not report IPv6 origins");
        assertEquals(prefixOrigin(address.prefixOrigin()) + '|' + suffixOrigin(address.suffixOrigin()), reported,
                "IP_ADAPTER_UNICAST_ADDRESS PrefixOrigin/SuffixOrigin offsets must match Get-NetIPAddress");
    }

    @Test
    void directedArpResolutionFindsTheActiveGateway() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        IphlpAdapter active = activeAdapter();
        assumeTrue(active != null, "no active adapter with an IPv4 gateway");
        Iphlp.NeighborResolution result = Iphlp.resolveNeighbor(active.ifIndex(), active.gatewayV4());
        assertTrue(result.checked(), "ResolveIpNetEntry2 must complete for the active gateway: " + result.code());
        assertTrue(result.mac().matches("([0-9A-F]{2}:){5}[0-9A-F]{2}"),
                "the active gateway must resolve to a MAC: " + result.mac());
    }

    @Test
    void directedNdpResolutionFindsTheActiveIpv6Gateway() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        IphlpAdapter active = activeAdapter();
        assumeTrue(active != null && active.gatewayV6() != null && !active.gatewayV6().isBlank(),
                "no active adapter with an IPv6 gateway");
        int ifIndex = active.ipv6IfIndex() > 0 ? active.ipv6IfIndex() : active.ifIndex();
        Iphlp.NeighborResolution result = Iphlp.resolveNeighbor(ifIndex, active.gatewayV6());
        assertTrue(result.checked(), "ResolveIpNetEntry2 NDP must complete for the IPv6 gateway: " + result.code());
        assertTrue(result.mac().matches("([0-9A-F]{2}:){5}[0-9A-F]{2}"),
                "the IPv6 gateway must resolve to a MAC: " + result.mac());
    }

    private static IphlpAdapter activeAdapter() {
        for (IphlpAdapter a: Iphlp.adapters()) {
            if (a.up() && a.gatewayV4() != null && !a.gatewayV4().isBlank() && !a.unicastV4().isEmpty()) return a;
        }
        return null;
    }

    private static String prefixOrigin(int origin) {
        return switch (origin) {
            case 1 -> "Manual";
            case 2 -> "WellKnown";
            case 3 -> "Dhcp";
            case 4 -> "RouterAdvertisement";
            default -> "Other";
        };
    }

    private static String suffixOrigin(int origin) {
        return switch (origin) {
            case 1 -> "Manual";
            case 2 -> "WellKnown";
            case 3 -> "Dhcp";
            case 4 -> "Link";
            case 5 -> "Random";
            default -> "Other";
        };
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
