package com.nexus.diagnosis.net;

import com.nexus.diagnosis.TestShell;
import java.util.List;

import com.nexus.diagnosis.data.IphlpAdapter;
import com.nexus.diagnosis.data.IphlpRoute;
import com.nexus.diagnosis.data.IphlpUnicast;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import com.nexus.diagnosis.win.Iphlp;

/**
 * Valida empiricamente los layouts nativos añadidos: el prefijo unicast (OnLinkPrefixLength), la MTU por
 * familia (MIB_IPINTERFACE_ROW.NlMtu), la velocidad de enlace (GAA) y la tabla de rutas (MIB_IPFORWARD_ROW2)
 * contra PowerShell. Se saltan con mensaje cuando el binding o el dato de campo no estan disponibles.
 */
class AdapterFactsTest {

    @Test
    void unicastPrefixMatchesGetNetIPAddress() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null && !primary.unicastV4().isEmpty(), "no active adapter with an IPv4 address");
        IphlpUnicast u = primary.unicastV4().get(0);
        long expected = TestShell.firstLong(TestShell.ps("(Get-NetIPAddress -IPAddress '" + u.ip() + "' -AddressFamily IPv4).PrefixLength"));
        assumeTrue(expected >= 0, "PowerShell reported no PrefixLength for " + u.ip());
        assertEquals((int) expected, u.prefix(), "OnLinkPrefixLength must match Get-NetIPAddress PrefixLength for " + u.ip());
    }

    @Test
    void perFamilyMtuMatchesGetNetIPInterface() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null, "no active adapter");
        String alias = primary.friendly();
        long v4 = TestShell.firstLong(TestShell.ps("(Get-NetIPInterface -InterfaceAlias '" + alias + "' -AddressFamily IPv4).NlMtu"));
        assumeTrue(v4 > 0, "no IPv4 NlMtu for " + alias);
        assertEquals((int) v4, primary.mtuV4(), "IPv4 NlMtu must match Get-NetIPInterface for " + alias);
        long v6 = TestShell.firstLong(TestShell.ps("(Get-NetIPInterface -InterfaceAlias '" + alias + "' -AddressFamily IPv6).NlMtu"));
        if (v6 > 0 && v6 < 0xFFFFFFFFL) {
            assertEquals((int) v6, primary.mtuV6(), "IPv6 NlMtu must match Get-NetIPInterface for " + alias);
        }
    }

    @Test
    void linkSpeedWithinOrderOfMagnitude() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null && primary.txSpeed() > 0, "no active adapter link speed");
        long ps = TestShell.firstLong(TestShell.ps("(Get-NetAdapter | Where-Object { $_.MacAddress -eq '"
                + primary.mac().replace(':', '-') + "' }).TransmitLinkSpeed"));
        assumeTrue(ps > 0, "Get-NetAdapter reported no TransmitLinkSpeed");
        double ratio = (double) primary.txSpeed() / ps;
        assertTrue(ratio >= 0.1 && ratio <= 10.0,
                "GAA link speed " + primary.txSpeed() + " must be within an order of magnitude of Get-NetAdapter " + ps);
    }

    @Test
    void routeTableHasDefaultMatchingGatewayAndSaneCount() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        List<IphlpRoute> routes = Iphlp.routes();
        assumeTrue(!routes.isEmpty(), "no routes reported");
        String gw = null;
        for (IphlpAdapter a: Iphlp.adapters()) {
            if (a.up() && a.gatewayV4() != null && !a.gatewayV4().isBlank()) {
                gw = a.gatewayV4();
                break;
            }
        }
        assumeTrue(gw != null, "no adapter with an IPv4 gateway");
        boolean defaultMatches = false;
        for (IphlpRoute r: routes) {
            if (r.isDefault() && r.destPrefix().indexOf(':') < 0 && r.nextHop().equals(gw)) defaultMatches = true;
        }
        assertTrue(defaultMatches, "a v4 default route must have nextHop == Iphlp gateway " + gw);

        long psCount = TestShell.firstLong(TestShell.ps("(Get-NetRoute).Count"));
        assumeTrue(psCount > 0, "Get-NetRoute reported no count");
        // BANDA HOLGADA: GetIpForwardTable2 Y Get-NetRoute NO SON 1:1 EXACTO, PERO DEBEN QUEDAR EN EL MISMO ORDEN
        assertTrue(routes.size() >= psCount * 0.6 && routes.size() <= psCount * 1.4,
                "route count " + routes.size() + " must be near Get-NetRoute count " + psCount);
    }

    @Test
    void primaryRouteIgnoresAStaleRouteOnDisconnectedWifi() {
        List<IphlpAdapter> adapters = List.of(
                adapter(22, 6, 1, 15, "192.168.1.2", "192.168.1.1"),
                adapter(20, 71, 2, 35, "10.117.102.173", "10.117.96.1"));
        List<IphlpRoute> routes = List.of(
                new IphlpRoute("0.0.0.0", 0, "10.117.96.1", 20, 0, false),
                new IphlpRoute("0.0.0.0", 0, "192.168.1.1", 22, 256, false));

        assertEquals(22, AdapterFacts.primaryIfIndex(adapters, routes));
    }

    private static IphlpAdapter adapter(int ifIndex, int ifType, int operStatus, int metric, String ip, String gateway) {
        return new IphlpAdapter("NIC " + ifIndex, "NIC " + ifIndex, "AA:BB:CC:DD:EE:FF", "{" + ifIndex + "}",
                ifIndex, ifIndex, 1500, ifType, operStatus, 1_000_000_000L, 1_000_000_000L, metric, metric,
                List.of(new IphlpUnicast(ip, 24, 4, 3, 3)), List.of(), List.of(), List.of(), gateway, "", true, gateway, "");
    }
}
