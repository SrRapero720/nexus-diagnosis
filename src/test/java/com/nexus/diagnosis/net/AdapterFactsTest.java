package com.nexus.diagnosis.net;

import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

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
        Iphlp.Unicast u = primary.unicastV4().get(0);
        long expected = Shell.firstLong(Shell.ps("(Get-NetIPAddress -IPAddress '" + u.ip() + "' -AddressFamily IPv4).PrefixLength"));
        assumeTrue(expected >= 0, "PowerShell reported no PrefixLength for " + u.ip());
        assertEquals((int) expected, u.prefix(), "OnLinkPrefixLength must match Get-NetIPAddress PrefixLength for " + u.ip());
    }

    @Test
    void perFamilyMtuMatchesGetNetIPInterface() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null, "no active adapter");
        String alias = primary.friendly();
        long v4 = Shell.firstLong(Shell.ps("(Get-NetIPInterface -InterfaceAlias '" + alias + "' -AddressFamily IPv4).NlMtu"));
        assumeTrue(v4 > 0, "no IPv4 NlMtu for " + alias);
        assertEquals((int) v4, primary.mtuV4(), "IPv4 NlMtu must match Get-NetIPInterface for " + alias);
        long v6 = Shell.firstLong(Shell.ps("(Get-NetIPInterface -InterfaceAlias '" + alias + "' -AddressFamily IPv6).NlMtu"));
        if (v6 > 0 && v6 < 0xFFFFFFFFL) {
            assertEquals((int) v6, primary.mtuV6(), "IPv6 NlMtu must match Get-NetIPInterface for " + alias);
        }
    }

    @Test
    void linkSpeedWithinOrderOfMagnitude() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null && primary.txSpeed() > 0, "no active adapter link speed");
        long ps = Shell.firstLong(Shell.ps("(Get-NetAdapter | Where-Object { $_.MacAddress -eq '"
                + primary.mac().replace(':', '-') + "' }).TransmitLinkSpeed"));
        assumeTrue(ps > 0, "Get-NetAdapter reported no TransmitLinkSpeed");
        double ratio = (double) primary.txSpeed() / ps;
        assertTrue(ratio >= 0.1 && ratio <= 10.0,
                "GAA link speed " + primary.txSpeed() + " must be within an order of magnitude of Get-NetAdapter " + ps);
    }

    @Test
    void routeTableHasDefaultMatchingGatewayAndSaneCount() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        List<Iphlp.Route> routes = Iphlp.routes();
        assumeTrue(!routes.isEmpty(), "no routes reported");
        String gw = null;
        for (Iphlp.Adapter a: Iphlp.adapters()) {
            if (a.up() && a.gatewayV4() != null && !a.gatewayV4().isBlank()) {
                gw = a.gatewayV4();
                break;
            }
        }
        assumeTrue(gw != null, "no adapter with an IPv4 gateway");
        boolean defaultMatches = false;
        for (Iphlp.Route r: routes) {
            if (r.isDefault() && r.destPrefix().indexOf(':') < 0 && r.nextHop().equals(gw)) defaultMatches = true;
        }
        assertTrue(defaultMatches, "a v4 default route must have nextHop == Iphlp gateway " + gw);

        long psCount = Shell.firstLong(Shell.ps("(Get-NetRoute).Count"));
        assumeTrue(psCount > 0, "Get-NetRoute reported no count");
        // BANDA HOLGADA: GetIpForwardTable2 Y Get-NetRoute NO SON 1:1 EXACTO, PERO DEBEN QUEDAR EN EL MISMO ORDEN
        assertTrue(routes.size() >= psCount * 0.6 && routes.size() <= psCount * 1.4,
                "route count " + routes.size() + " must be near Get-NetRoute count " + psCount);
    }
}
