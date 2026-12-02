package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.Tr064Result;
import mx.nexus.diagnosis.data.Tr064Result.Access;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica la sonda TR-064 contra un router local simulado sin enviar nunca credenciales. */
@DisplayName("TR-064")
public class Tr064Test {
    private static final String DESCRIPTION = "<?xml version=\"1.0\"?><root xmlns=\"urn:dslforum-org:device-1-0\"><device>"
            + "<deviceType>urn:dslforum-org:device:InternetGatewayDevice:1</deviceType><friendlyName>FRITZ!Box 7590</friendlyName>"
            + "<manufacturer>AVM</manufacturer><modelName>FRITZ!Box 7590</modelName><modelNumber>avm</modelNumber><serviceList>"
            + "<service><serviceType>urn:dslforum-org:service:DeviceInfo:1</serviceType><controlURL>/upnp/control/deviceinfo</controlURL></service>"
            + "<service><serviceType>urn:dslforum-org:service:Hosts:1</serviceType><controlURL>/upnp/control/hosts</controlURL></service>"
            + "<service><serviceType>urn:dslforum-org:service:WLANConfiguration:1</serviceType><controlURL>/upnp/control/wlan1</controlURL></service>"
            + "</serviceList></device></root>";

    private static int closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        }
    }

    @Test
    @DisplayName("Datos entregados sin contraseña: ámbar, con cada acción y sin enviar credenciales")
    void exposedDataIsAmber() throws IOException {
        try (UpnpFixture fixture = new UpnpFixture()) {
            fixture.document("/tr64desc.xml", DESCRIPTION);
            fixture.soap((action, body) -> switch (action) {
                case "GetInfo" -> body.contains("DeviceInfo") ? UpnpFixture.ok(action, Map.of("NewManufacturerName", "AVM",
                        "NewModelName", "FRITZ!Box 7590", "NewSoftwareVersion", "154.07.57", "NewHardwareVersion", "FRITZ!Box 7590"))
                        : UpnpFixture.fault(606);
                case "GetHostNumberOfEntries" -> new UpnpFixture.Answer(401, "", "Digest realm=\"F!Box SOAP-Auth\", nonce=\"x\", qop=\"auth\"");
                default -> UpnpFixture.fault(401);
            });
            final Tr064Result result = Tr064.inspect(Ip.LOOPBACK, Ip.LOOPBACK, fixture.port(), closedPort(), fixture.group(), 600);
            assertTrue(result.present());
            assertEquals(fixture.port(), result.port());
            assertFalse(result.https());
            assertEquals("154.07.57", result.softwareVersion());
            assertEquals(State.AMBER, result.state());
            assertEquals(List.of(Access.OPEN, Access.PROTECTED, Access.PROTECTED), result.actions().stream().map(Tr064Result.Action::access).toList());
            assertEquals("Pide usuario y contraseña (Digest)", result.actions().get(1).detail());
            assertEquals(1, result.findings().size());
            assertTrue(fixture.credentials().isEmpty());
            assertTrue(fixture.actions().stream().allMatch(action -> action.startsWith("Get")));
        }
    }

    @Test
    @DisplayName("Todas las consultas protegidas y el puerto HTTPS abierto: bueno")
    void protectedIsGood() throws IOException {
        try (UpnpFixture fixture = new UpnpFixture(); ServerSocket tls = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            fixture.document("/tr64desc.xml", DESCRIPTION);
            fixture.soap((action, body) -> new UpnpFixture.Answer(401, "", "Digest realm=\"x\""));
            final Tr064Result result = Tr064.inspect(Ip.LOOPBACK, Ip.LOOPBACK, fixture.port(), tls.getLocalPort(), fixture.group(), 600);
            assertTrue(result.https());
            assertEquals(State.GOOD, result.state());
            assertTrue(result.findings().isEmpty());
            assertEquals("", result.softwareVersion());
        }
    }

    @Test
    @DisplayName("Sin el puerto 49000 la descripción se encuentra por SSDP")
    void ssdpFallback() throws IOException {
        try (UpnpFixture fixture = new UpnpFixture()) {
            fixture.document("/tr64desc.xml", DESCRIPTION);
            fixture.announce("urn:dslforum-org:device:InternetGatewayDevice:1", "/tr64desc.xml");
            final Tr064Result result = Tr064.inspect(Ip.LOOPBACK, Ip.LOOPBACK, closedPort(), closedPort(), fixture.group(), 600);
            assertTrue(result.present());
            assertEquals(fixture.port(), result.port());
        }
    }

    @Test
    @DisplayName("El respaldo SSDP ignora una LOCATION que apunta a otro equipo y no le envía nada")
    void ssdpFallbackRejectsAnotherHost() throws IOException {
        try (UpnpFixture gateway = new UpnpFixture(); UpnpFixture other = new UpnpFixture("127.0.0.2")) {
            other.document("/tr64desc.xml", DESCRIPTION);
            gateway.announce("urn:dslforum-org:device:InternetGatewayDevice:1", other.base() + "/tr64desc.xml");
            final Tr064Result result = Tr064.inspect(Ip.LOOPBACK, Ip.LOOPBACK, closedPort(), closedPort(), gateway.group(), 400);
            assertFalse(result.present());
            assertTrue(other.requests().isEmpty(), other.requests().toString());
        }
    }

    @Test
    @DisplayName("Sin TR-064, o con una descripción que no es del foro DSL, queda como no disponible")
    void absentIsNeutral() throws IOException {
        try (UpnpFixture fixture = new UpnpFixture()) {
            Tr064Result result = Tr064.inspect(Ip.LOOPBACK, Ip.LOOPBACK, closedPort(), closedPort(), fixture.group(), 300);
            assertFalse(result.present());
            assertEquals(State.NEUTRAL, result.state());
            assertEquals("No disponible.", result.summary());
            fixture.document("/tr64desc.xml", UpnpFixture.igd(1, "WANIPConnection:1"));
            result = Tr064.inspect(Ip.LOOPBACK, Ip.LOOPBACK, fixture.port(), closedPort(), fixture.group(), 300);
            assertFalse(result.present());
        }
    }
}
