package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Finding;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.UpnpResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica la lectura del IGD UPnP contra un router local simulado y que nunca se usen acciones de escritura. */
@DisplayName("UPnP IGD")
public class UpnpTest {
    private static final String IGD1 = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
    private static final String IGD2 = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";
    private static final Pattern INDEX = Pattern.compile("<NewPortMappingIndex>(\\d+)<"), PROTOCOL = Pattern.compile("<NewProtocol>(\\w+)<");

    @Test
    @DisplayName("Lee IP WAN, estado, enlace y redirecciones, y marca doble NAT y puertos sensibles")
    void readsGatewayAndFlagsRisks() throws IOException {
        try (UpnpFixture fixture = new UpnpFixture()) {
            fixture.document("/igd/desc.xml", UpnpFixture.igd(1, "WANIPConnection:1"));
            fixture.announce(IGD1, "/igd/desc.xml");
            fixture.soap((action, body) -> switch (action) {
                case "GetExternalIPAddress" -> UpnpFixture.ok(action, Map.of("NewExternalIPAddress", "192.168.100.5"));
                case "GetStatusInfo" -> UpnpFixture.ok(action, Map.of("NewConnectionStatus", "Connected", "NewUptime", "3600"));
                case "GetConnectionTypeInfo" -> UpnpFixture.ok(action, Map.of("NewConnectionType", "IP_Routed"));
                case "GetNATRSIPStatus" -> UpnpFixture.ok(action, Map.of("NewRSIPAvailable", "0", "NewNATEnabled", "1"));
                case "GetCommonLinkProperties" -> UpnpFixture.ok(action, Map.of("NewWANAccessType", "Ethernet",
                        "NewLayer1UpstreamMaxBitRate", "100000000", "NewLayer1DownstreamMaxBitRate", "200000000"));
                case "GetGenericPortMappingEntry" -> {
                    final Matcher index = INDEX.matcher(body);
                    final int entry = index.find() ? Integer.parseInt(index.group(1)) : -1;
                    yield entry == 0 ? UpnpFixture.ok(action, Map.of("NewRemoteHost", "", "NewExternalPort", "3389", "NewProtocol", "TCP",
                            "NewInternalPort", "3389", "NewInternalClient", "127.0.0.1", "NewEnabled", "1",
                            "NewPortMappingDescription", "RDP <script>", "NewLeaseDuration", "0"))
                            : entry == 1 ? UpnpFixture.ok(action, Map.of("NewExternalPort", "51820", "NewProtocol", "UDP", "NewInternalPort", "51820",
                            "NewInternalClient", "127.0.0.1", "NewEnabled", "1", "NewPortMappingDescription", "WireGuard", "NewLeaseDuration", "3600"))
                            : UpnpFixture.fault(713);
                }
                default -> UpnpFixture.fault(401);
            });
            final UpnpResult result = Upnp.inspect(Ip.LOOPBACK, Ip.LOOPBACK, fixture.group(), 600);
            assertTrue(result.present());
            assertEquals(Ip.LOOPBACK, result.host());
            assertEquals("Huawei", result.manufacturer());
            assertEquals(1, result.version());
            assertEquals(Ip.parse("192.168.100.5"), result.externalIp());
            assertTrue(result.doubleNat());
            assertFalse(result.cgnat());
            assertEquals("Connected", result.connectionStatus());
            assertEquals("IP_Routed", result.connectionType());
            assertTrue(result.natEnabled());
            assertEquals(3600, result.uptimeSeconds());
            assertEquals("Ethernet", result.accessType());
            assertEquals(200_000_000L, result.downstreamBps());
            assertEquals(2, result.mappings().size());
            assertEquals("RDP <script>", result.mappings().getFirst().description());
            assertEquals(State.BAD, result.state());
            assertTrue(result.findings().stream().map(Finding::title).toList().containsAll(List.of("Doble NAT",
                    "Puerto sensible abierto a Internet por UPnP", "Redirecciones permanentes", "Redirecciones hacia este equipo", "UPnP IGD activo")));
            // SOLO LECTURA: NINGUNA ACCION Add*, Delete* NI Set*
            assertTrue(fixture.actions().stream().allMatch(action -> action.startsWith("Get")), fixture.actions().toString());
            assertTrue(fixture.searches().stream().anyMatch(search -> search.contains(IGD2)));
        }
    }

    @Test
    @DisplayName("Un IGD:2 que rechaza el índice entrega su lista de redirecciones por protocolo")
    void igd2ListsMappings() throws IOException {
        try (UpnpFixture fixture = new UpnpFixture()) {
            fixture.document("/d.xml", UpnpFixture.igd(2, "WANIPConnection:2"));
            fixture.announce(IGD2, "/d.xml");
            fixture.soap((action, body) -> switch (action) {
                case "GetExternalIPAddress" -> UpnpFixture.ok(action, Map.of("NewExternalIPAddress", "100.64.3.4"));
                case "GetStatusInfo" -> UpnpFixture.ok(action, Map.of("NewConnectionStatus", "Connected"));
                case "GetGenericPortMappingEntry" -> UpnpFixture.fault(606);
                case "GetListOfPortMappings" -> {
                    final Matcher protocol = PROTOCOL.matcher(body);
                    yield protocol.find() && protocol.group(1).equals("TCP") ? UpnpFixture.ok(action, Map.of("NewPortListing",
                            "<p:PortMappingList xmlns:p=\"urn:schemas-upnp-org:gw:WANIPConnection\"><p:PortMappingEntry><p:NewRemoteHost></p:NewRemoteHost>"
                                    + "<p:NewExternalPort>8080</p:NewExternalPort><p:NewProtocol>TCP</p:NewProtocol><p:NewInternalPort>80</p:NewInternalPort>"
                                    + "<p:NewInternalClient>127.0.0.1</p:NewInternalClient><p:NewEnabled>1</p:NewEnabled><p:NewDescription>web</p:NewDescription>"
                                    + "<p:NewLeaseTime>7200</p:NewLeaseTime></p:PortMappingEntry></p:PortMappingList>"))
                            : UpnpFixture.fault(730);
                }
                default -> UpnpFixture.fault(401);
            });
            final UpnpResult result = Upnp.inspect(Ip.LOOPBACK, Ip.LOOPBACK, fixture.group(), 600);
            assertEquals(2, result.version());
            assertTrue(result.cgnat());
            assertEquals(1, result.mappings().size());
            assertEquals("web", result.mappings().getFirst().description());
            assertEquals(7200, result.mappings().getFirst().leaseSeconds());
            assertEquals(State.AMBER, result.state());
        }
    }

    @Test
    @DisplayName("Un IGD que no es la puerta de enlace se ignora sin pedirle nada")
    void ignoresAnIgdThatIsNotTheGateway() throws IOException {
        try (UpnpFixture fixture = new UpnpFixture()) {
            fixture.document("/igd/desc.xml", UpnpFixture.igd(1, "WANIPConnection:1"));
            fixture.announce(IGD1, "/igd/desc.xml");
            final UpnpResult result = Upnp.inspect(Ip.LOOPBACK, Ip.parse("127.0.0.2"), fixture.group(), 400);
            assertFalse(result.present());
            assertTrue(result.summary().contains("no son la puerta de enlace"), result.summary());
            assertTrue(fixture.requests().isEmpty(), fixture.requests().toString());
        }
    }

    @Test
    @DisplayName("Una respuesta del gateway con LOCATION en otro equipo nunca dirige peticiones a ese equipo")
    void locationOnAnotherHostIsIgnored() throws IOException {
        try (UpnpFixture gateway = new UpnpFixture(); UpnpFixture other = new UpnpFixture("127.0.0.2")) {
            other.document("/igd/desc.xml", UpnpFixture.igd(1, "WANIPConnection:1"));
            other.soap((action, body) -> UpnpFixture.ok(action, Map.of()));
            gateway.announce(IGD1, other.base() + "/igd/desc.xml");
            final UpnpResult result = Upnp.inspect(Ip.LOOPBACK, Ip.LOOPBACK, gateway.group(), 400);
            assertFalse(result.present());
            assertTrue(other.requests().isEmpty(), other.requests().toString());
            assertTrue(gateway.actions().isEmpty());
        }
    }

    @Test
    @DisplayName("Un IGD que responde lento a propósito no retiene la inspección: todas las acciones comparten un plazo")
    void slowGatewayIsBoundedByTheSharedDeadline() throws IOException {
        try (UpnpFixture fixture = new UpnpFixture()) {
            fixture.document("/igd/desc.xml", UpnpFixture.igd(1, "WANIPConnection:1"));
            fixture.announce(IGD1, "/igd/desc.xml");
            // CADA ACCION TARDA 250 ms (MENOS QUE EL PLAZO DE 400) Y LA TABLA DE REDIRECCIONES NUNCA TERMINA
            fixture.soap((action, body) -> {
                try { Thread.sleep(250); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
                return action.equals("GetGenericPortMappingEntry") ? UpnpFixture.ok(action, Map.of("NewExternalPort", "8080",
                        "NewProtocol", "TCP", "NewInternalPort", "80", "NewInternalClient", "127.0.0.1", "NewLeaseDuration", "60"))
                        : UpnpFixture.ok(action, Map.of());
            });
            final long started = System.nanoTime();
            final UpnpResult result = Upnp.inspect(Ip.LOOPBACK, Ip.LOOPBACK, fixture.group(), 400);
            final long elapsedMs = (System.nanoTime() - started) / 1_000_000;
            // SIN PLAZO COMPARTIDO SERIAN 8 + 65 ACCIONES DE 250 ms (MAS DE 18 s). CON EL SON 8 x 400 ms MAS BUSQUEDA Y DESCRIPCION
            assertTrue(elapsedMs < 6_000, "took " + elapsedMs + " ms");
            assertTrue(result.present());
            assertTrue(result.truncated(), "a list cut by the deadline is marked as incomplete");
            assertTrue(result.mappings().size() < 64);
        }
    }

    @Test
    @DisplayName("Sin respuesta SSDP el IGD no está presente y el veredicto es neutral")
    void absentGateway() throws IOException {
        try (UpnpFixture fixture = new UpnpFixture()) {
            final UpnpResult result = Upnp.inspect(Ip.LOOPBACK, Ip.LOOPBACK, fixture.group(), 300);
            assertFalse(result.present());
            assertEquals(State.NEUTRAL, result.state());
            assertTrue(result.summary().contains("No se encontró"));
            assertTrue(fixture.actions().isEmpty());
        }
    }
}
