package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.Ip;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

// PARAMETROS QUE RECIBEN LOS METODOS Create DEL PROVEEDOR NetTCPIP; NINGUNA PRUEBA ESCRIBE EN WINDOWS
class NetTcpipTest {
    @Test
    void addressParametersCarryFamilyUnzonedTextAndStore() {
        Map<String, Object> temporary = NetTcpip.addressParams(12, Ip.parse("fe80::20%12"), 64, true);
        assertEquals(23, temporary.get("AddressFamily"));
        assertEquals("fe80::20", temporary.get("IPAddress"), "la zona %n no viaja: la interfaz va aparte");
        assertEquals(64, temporary.get("PrefixLength"));
        assertEquals("ActiveStore", temporary.get("PolicyStore"));
        Map<String, Object> fixed = NetTcpip.addressParams(12, Ip.parse("192.168.10.20"), 24, false);
        assertEquals(2, fixed.get("AddressFamily"));
        assertEquals("192.168.10.20", fixed.get("IPAddress"));
        assertFalse(fixed.containsKey("PolicyStore"), "sin almacén la dirección se crea en el activo y el persistente");
        assertEquals(false, fixed.get("SkipAsSource"));
    }

    @Test
    void routeParametersDescribeTheDefaultRouteOfTheNextHopFamily() {
        Map<String, Object> v6 = NetTcpip.routeParams(12, Ip.parse("fe80::1%12"), 15);
        assertEquals(23, v6.get("AddressFamily"));
        assertEquals("::/0", v6.get("DestinationPrefix"));
        assertEquals("fe80::1", v6.get("NextHop"));
        assertEquals(15, v6.get("RouteMetric"));
        assertEquals(0, v6.get("Publish"));
        Map<String, Object> v4 = NetTcpip.routeParams(12, Ip.parse("192.168.10.1"), 1);
        assertEquals(2, v4.get("AddressFamily"));
        assertEquals("0.0.0.0/0", v4.get("DestinationPrefix"));
        assertEquals(1, v4.get("RouteMetric"));
    }
}
