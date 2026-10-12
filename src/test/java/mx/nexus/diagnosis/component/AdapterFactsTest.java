package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.TestShell;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import mx.nexus.diagnosis.nativebridge.Iphlp;

// CONTRASTA PREFIJOS UNICAST, MTU POR FAMILIA, VELOCIDAD DE ENLACE Y RUTAS NATIVAS CON POWERSHELL.
// OMITE LAS PRUEBAS CUANDO EL ENLACE NATIVO O EL DATO REAL NO ESTÁN DISPONIBLES.
class AdapterFactsTest {

    @Test
    void unicastPrefixMatchesGetNetIPAddress() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        Adapter primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null && !primary.unicastV4().isEmpty(), "no active adapter with an IPv4 address");
        AssignedIp u = primary.unicastV4().get(0);
        long expected = TestShell.firstLong(TestShell.ps("(Get-NetIPAddress -IPAddress '" + u.ip() + "' -AddressFamily IPv4).PrefixLength"));
        assumeTrue(expected >= 0, "PowerShell reported no PrefixLength for " + u.ip());
        assertEquals((int) expected, u.prefixLength(), "OnLinkPrefixLength must match Get-NetIPAddress PrefixLength for " + u.ip());
    }

    @Test
    void perFamilyMtuMatchesGetNetIPInterface() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        Adapter primary = AdapterFacts.capture().primary();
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
        Adapter primary = AdapterFacts.capture().primary();
        assumeTrue(primary != null && primary.txSpeed() > 0 && primary.mac() != null, "no active adapter link speed");
        long ps = TestShell.firstLong(TestShell.ps("(Get-NetAdapter | Where-Object { $_.MacAddress -eq '"
                + primary.mac().text().replace(':', '-') + "' }).TransmitLinkSpeed"));
        assumeTrue(ps > 0, "Get-NetAdapter reported no TransmitLinkSpeed");
        double ratio = (double) primary.txSpeed() / ps;
        assertTrue(ratio >= 0.1 && ratio <= 10.0,
                "GAA link speed " + primary.txSpeed() + " must be within an order of magnitude of Get-NetAdapter " + ps);
    }

    @Test
    void routeTableHasDefaultMatchingGatewayAndSaneCount() {
        assumeTrue(Iphlp.available(), "iphlpapi binding unavailable");
        List<Route> routes = Iphlp.routes();
        assumeTrue(!routes.isEmpty(), "no routes reported");
        Ip gw = null;
        for (Adapter a: Iphlp.adapters()) {
            if (a.up() && a.gatewayV4() != null) {
                gw = a.gatewayV4();
                break;
            }
        }
        assumeTrue(gw != null, "no adapter with an IPv4 gateway");
        boolean defaultMatches = false;
        for (Route r: routes) {
            if (r.isDefault() && !r.v6() && gw.same(r.nextHop())) defaultMatches = true;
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
        List<Adapter> adapters = List.of(
                adapter(22, 6, 1, 15, "192.168.1.2", "192.168.1.1"),
                adapter(20, 71, 2, 35, "10.117.102.173", "10.117.96.1"));
        List<Route> routes = List.of(
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("10.117.96.1"), 20, 0, false),
                new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 22, 256, false));

        assertEquals(22, AdapterFacts.primary(adapters, routes).ifIndex());
    }

    @Test
    void aVpnThatPresentsAsEthernetNeverBecomesThePrimary() {
        // DRIVERS VPN CON ifType 6 FUERA DE LA LISTA DE PALABRAS CLAVE: SU PAR /1 DEFINE LA SALIDA, NO EL NIC PRIMARIO
        Adapter ethernet = adapter(10, 6, 1, 25, "192.168.1.10", "192.168.1.1");
        List<Route> routes = List.of(new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 10, 0, false),
                new Route(Prefix.parse("0.0.0.0/1"), Ip.parse("10.8.0.1"), 20, 0, false),
                new Route(Prefix.parse("128.0.0.0/1"), Ip.parse("10.8.0.1"), 20, 0, false));
        for (String driver: List.of("Juniper Networks Virtual Adapter", "ZeroTier Virtual Port", "SonicWALL Virtual NIC",
                "Check Point Virtual Network Adapter For Endpoint VPN Client")) {
            Adapter vpn = new Adapter("VPN", driver, null, "{20}", Adapter.category(6, driver), true, 6, 20, 20, 1, 1, 1400, 1400,
                    1, 1, false, null, "", List.of(new AssignedIp(Ip.parse("10.8.0.6"), 24, 4, 1, 1)), List.of(), List.of(),
                    List.of(), null, null, false, false);
            Adapter.Snapshot snapshot = new Adapter.Snapshot(List.of(ethernet, vpn), AdapterFacts.primary(List.of(ethernet, vpn), routes), routes);
            assertEquals(ethernet, snapshot.primary(), driver);
            assertEquals(vpn, AdapterFacts.effective(snapshot, List.of(), false), driver);
        }
    }

    @Test
    void effectiveFallsBackOnlyToAPrimaryThatCanStillCarryIpv4() {
        Adapter ethernet = adapter(10, 6, 1, 25, "192.168.1.10", "192.168.1.1");
        Adapter.Snapshot unrouted = new Adapter.Snapshot(List.of(ethernet), ethernet, List.of());
        assertNull(AdapterFacts.owner(unrouted, List.of(), false));
        assertEquals(ethernet, AdapterFacts.effective(unrouted, List.of(), false));
        assertNull(AdapterFacts.effective(unrouted, List.of(), true));

        // IGNOREDEFAULTROUTES SIN UNA VPN QUE CUBRA INTERNET: EL NIC SIGUE SIENDO PRIMARIO PERO NADIE LLEVA LA SALIDA IPV4
        Adapter ignored = new Adapter("NIC 10", "NIC 10", null, "{10}", Adapter.Category.ETHERNET, true, 6, 10, 10, 1, 1, 1500, 1500,
                25, 25, true, null, "", List.of(new AssignedIp(Ip.parse("192.168.1.10"), 24, 4, 3, 3)), List.of(), List.of(),
                List.of(), Ip.parse("192.168.1.1"), null, true, false);
        List<Route> routes = List.of(new Route(Prefix.parse("0.0.0.0/0"), Ip.parse("192.168.1.1"), 10, 0, false));
        Adapter.Snapshot restricted = new Adapter.Snapshot(List.of(ignored), AdapterFacts.primary(List.of(ignored), routes), routes);
        assertEquals(ignored, restricted.primary());
        assertNull(AdapterFacts.effective(restricted, List.of(), false));
    }

    private static Adapter adapter(int ifIndex, int ifType, int operStatus, int metric, String ip, String gateway) {
        return new Adapter("NIC " + ifIndex, "NIC " + ifIndex, Mac.parse("AA:BB:CC:DD:EE:FF"), "{" + ifIndex + "}",
                Adapter.category(ifType, "NIC " + ifIndex), operStatus == 1, ifType, ifIndex, ifIndex, 1_000_000_000L,
                1_000_000_000L, 1500, 1500, metric, metric, true, Ip.parse(gateway), "",
                List.of(new AssignedIp(Ip.parse(ip), 24, 4, 3, 3)), List.of(), List.of(), List.of(), Ip.parse(gateway),
                null, false, false);
    }
}
