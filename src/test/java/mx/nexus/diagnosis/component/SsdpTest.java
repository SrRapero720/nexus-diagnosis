package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.support.Threads;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica la búsqueda SSDP y la lectura acotada de descripciones UPnP contra un equipo local simulado. */
@DisplayName("SSDP y descripciones UPnP")
public class SsdpTest {
    private static final String IGD = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
    private static final Ip OTHER = Ip.parse("127.0.0.2");

    @Nested
    @DisplayName("Búsqueda")
    class Search {
        @Test
        @DisplayName("Envía un M-SEARCH válido y deduplica las respuestas por USN")
        void searchDeduplicates() throws IOException {
            try (UpnpFixture fixture = new UpnpFixture()) {
                fixture.announce(IGD, "/igd/desc.xml");
                final List<Ssdp.Reply> replies = Ssdp.search(Ip.LOOPBACK, fixture.group(), IGD, 500);
                assertEquals(1, replies.size());
                final Ssdp.Reply reply = replies.getFirst();
                assertEquals(Ip.LOOPBACK, reply.from());
                assertEquals(fixture.base() + "/igd/desc.xml", reply.location());
                assertEquals(IGD, reply.st());
                assertEquals("uuid:fixture::" + IGD, reply.usn());
                assertTrue(reply.server().contains("miniupnpd"));
                final String request = fixture.searches().getFirst();
                assertTrue(request.startsWith("M-SEARCH * HTTP/1.1\r\n"));
                assertTrue(request.contains("MAN: \"ssdp:discover\"\r\n") && request.contains("MX: 1\r\n") && request.contains("ST: " + IGD + "\r\n"));
            }
        }

        @Test
        @DisplayName("Rechaza un origen IPv6, un tipo con saltos de línea y un plazo fuera de rango")
        void searchValidatesInput() {
            assertThrows(IllegalArgumentException.class, () -> Ssdp.search(Ip.parse("fe80::1"), IGD, 500));
            assertThrows(IllegalArgumentException.class, () -> Ssdp.search(Ip.LOOPBACK, "ssdp:all\r\nX: y", 500));
            assertThrows(IllegalArgumentException.class, () -> Ssdp.search(Ip.LOOPBACK, IGD, 50));
        }

        @Test
        @DisplayName("Solo acepta respuestas HTTP 200 y normaliza las cabeceras")
        void replyParsing() {
            assertNull(Ssdp.reply(Ip.LOOPBACK, "NOTIFY * HTTP/1.1\r\nNT: x\r\n\r\n"));
            final Ssdp.Reply reply = Ssdp.reply(Ip.LOOPBACK, "HTTP/1.1 200 OK\nLocation: http://192.168.1.1:5000/d.xml\nSERVER: a\u0007b‮\n\n");
            assertEquals("http://192.168.1.1:5000/d.xml", reply.location());
            assertEquals("a b", reply.server());
            assertEquals("", reply.usn());
        }

        @Test
        @DisplayName("Un equipo que inunda de respuestas no agota el cupo ni oculta al router")
        void floodFromOneSenderDoesNotHideOthers() throws Exception {
            try (DatagramChannel router = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
                 DatagramChannel noisy = DatagramChannel.open().bind(new InetSocketAddress(OTHER.inet(), 0))) {
                final Thread helper = Threads.start("ssdp-flood", () -> {
                    try {
                        final SocketAddress searcher = router.receive(ByteBuffer.allocate(2_048));
                        // 600 RESPUESTAS VALIDAS Y DISTINTAS DE OTRO EQUIPO ANTES QUE LA DEL ROUTER
                        for (int i = 0; i < 600; i++)
                            noisy.send(ByteBuffer.wrap(("HTTP/1.1 200 OK\r\nST: " + IGD + "\r\nUSN: uuid:junk-" + i + "\r\nLOCATION: http://127.0.0.2/"
                                    + i + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII)), searcher);
                        router.send(ByteBuffer.wrap(("HTTP/1.1 200 OK\r\nST: " + IGD + "\r\nUSN: uuid:router\r\nLOCATION: http://127.0.0.1/d.xml\r\n\r\n")
                                .getBytes(StandardCharsets.US_ASCII)), searcher);
                    } catch (IOException closed) { /* LA PRUEBA YA TERMINO. */ }
                });
                final List<Ssdp.Reply> replies = Ssdp.search(Ip.LOOPBACK, (InetSocketAddress) router.getLocalAddress(), IGD, 1_500);
                helper.join(2_000);
                assertTrue(replies.stream().anyMatch(reply -> reply.usn().equals("uuid:router")), "the router reply is still read");
                assertTrue(replies.stream().filter(reply -> reply.from().equals(OTHER)).count() <= 16, "one sender keeps a bounded share");
            }
        }
    }

    @Nested
    @DisplayName("Descripción")
    class Describe {
        @Test
        @DisplayName("Lee subequipos, resuelve URL relativas y descarta las que apuntan a otro host")
        void describeResolvesUrls() throws IOException {
            try (UpnpFixture fixture = new UpnpFixture()) {
                fixture.document("/igd/desc.xml", UpnpFixture.igd(1, "WANIPConnection:1"));
                final Ssdp.Description device = Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, fixture.base() + "/igd/desc.xml", 1_000);
                assertEquals("Huawei", device.manufacturer());
                assertEquals("HG8145V5", device.modelNumber());
                assertEquals(fixture.base() + "/", device.presentationUrl());
                assertEquals("", device.services().getFirst().controlUrl());
                assertEquals(fixture.base() + "/l3f.xml", device.services().getFirst().scpdUrl());
                final Ssdp.Service connection = device.services("wanipconnection").getFirst();
                assertEquals(fixture.base() + "/igd/ctl/IPConn", connection.controlUrl());
                assertEquals(fixture.base() + "/ctl/CmnIfCfg", device.services("WANCommonInterfaceConfig").getFirst().controlUrl());
                assertEquals(1, device.devices().size());
                assertEquals(3, device.services("").size());
            }
        }

        @Test
        @DisplayName("URLBase del mismo equipo cambia la base de las URL relativas")
        void urlBaseIsHonored() throws IOException {
            try (UpnpFixture fixture = new UpnpFixture()) {
                fixture.document("/d.xml", "<root><URLBase>{base}/base/</URLBase><device><deviceType>t</deviceType><serviceList><service>"
                        + "<serviceType>s</serviceType><controlURL>ctl</controlURL></service></serviceList></device></root>");
                assertEquals(fixture.base() + "/base/ctl", Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, fixture.base() + "/d.xml", 1_000)
                        .services().getFirst().controlUrl());
            }
        }

        @Test
        @DisplayName("Rechaza ubicaciones fuera de la red, sin HTTP, por nombre, respuestas no 200 y documentos sin equipo")
        void describeRejectsUnsafeLocations() throws IOException {
            try (UpnpFixture fixture = new UpnpFixture()) {
                fixture.document("/empty.xml", "<root/>");
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, Ip.parse("192.168.1.1"), "http://192.168.1.1/d.xml", 500));
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, "https://127.0.0.1/d.xml", 500));
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, "http://localhost/d.xml", 500));
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, "http://user@127.0.0.1/d.xml", 500));
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, fixture.base() + "/missing.xml", 500));
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, fixture.base() + "/empty.xml", 500));
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, "not a url", 500));
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, null, fixture.base() + "/empty.xml", 500));
            }
        }

        @Test
        @DisplayName("Una LOCATION hacia otro equipo que el que respondió nunca se pide")
        void locationMustPointToTheSender() throws IOException {
            try (UpnpFixture fixture = new UpnpFixture(OTHER.text())) {
                fixture.document("/d.xml", UpnpFixture.igd(1, "WANIPConnection:1"));
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, fixture.base() + "/d.xml", 500));
                assertTrue(fixture.requests().isEmpty(), fixture.requests().toString());
                assertEquals("Huawei", Ssdp.describe(Ip.LOOPBACK, OTHER, fixture.base() + "/d.xml", 1_000).manufacturer());
            }
        }

        @Test
        @DisplayName("LOCATION, control y SCPD sin consulta ni fragmento: el portal visible sí los conserva")
        void queriesAndFragmentsAreRejected() throws IOException {
            try (UpnpFixture fixture = new UpnpFixture()) {
                fixture.document("/d.xml", "<root><device><deviceType>t</deviceType><presentationURL>/admin?lang=es</presentationURL><serviceList>"
                        + "<service><serviceType>s</serviceType><controlURL>/apply.cgi?reboot=1</controlURL><SCPDURL>/s.xml#x</SCPDURL></service>"
                        + "<service><serviceType>t</serviceType><controlURL>/ctl</controlURL><SCPDURL>/t.xml</SCPDURL></service>"
                        + "</serviceList></device></root>");
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, fixture.base() + "/d.xml?x=1", 500));
                assertThrows(IOException.class, () -> Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, fixture.base() + "/d.xml#x", 500));
                assertTrue(fixture.requests().isEmpty(), fixture.requests().toString());
                final Ssdp.Description device = Ssdp.describe(Ip.LOOPBACK, Ip.LOOPBACK, fixture.base() + "/d.xml", 1_000);
                assertEquals("", device.services().getFirst().controlUrl());
                assertEquals("", device.services().getFirst().scpdUrl());
                assertEquals(fixture.base() + "/ctl", device.services().getLast().controlUrl());
                assertEquals(fixture.base() + "/admin?lang=es", device.presentationUrl());
            }
        }

        @Test
        @DisplayName("Una dirección de este equipo nunca es un equipo UPnP")
        void ownAddressIsRejected() {
            Ip own = null;
            for (final Adapter nic: AdapterFacts.capture().nics())
                for (final AssignedIp assigned: nic.unicastV4())
                    if (own == null && assigned.prefixLength() > 0 && assigned.ip().scope() == Ip.Scope.PRIVATE) own = assigned.ip();
            assumeTrue(own != null, "needs a private IPv4 on this computer");
            final Ip self = own;
            final IOException rejected = assertThrows(IOException.class, () -> Ssdp.local(self, self, "http://" + self.text() + ":5000/d.xml"));
            assertTrue(rejected.getMessage().contains("this computer"), rejected.getMessage());
        }
    }
}
