package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.TestShell;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.DnsAggregate;
import mx.nexus.diagnosis.data.Ip;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;

import org.junit.jupiter.api.Test;

import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.ExtendedFlags;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.SimpleResolver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// CONTRASTA DNS CON 1.1.1.1 Y POWERSHELL: REGISTROS A, NXDOMAIN, AD Y SERVFAIL ANTE DNSSEC ROTO.
// LAS PRUEBAS DEPENDIENTES DE LA RED SE OMITEN CUANDO NO HAY SALIDA.
class DnsCheckTest {
    private static final Ip CF = Dns.CLOUDFLARE.primary(false);

    // RED DISPONIBLE: 1.1.1.1 RESPONDE UNA CONSULTA A DE example.com
    private static boolean online() {
        DnsCheck.Result r = DnsCheck.query(CF, "example.com", "A", 3000);
        return r.status() == DnsCheck.Status.OK && !r.answers().isEmpty();
    }

    @Test
    void aRecordMatchesResolveDnsName() {
        assumeTrue(online(), "network unavailable");
        DnsCheck.Result r = DnsCheck.query(CF, "example.com", "A", 3000);
        assertEquals(DnsCheck.Status.OK, r.status(), "example.com A must resolve NOERROR");

        Set<String> engine = new HashSet<>(r.answers());
        String ps = TestShell.ps("(Resolve-DnsName -Server " + CF + " -Type A -Name example.com -DnsOnly -NoHostsFile"
                + " | Where-Object {$_.Type -eq 'A'}).IPAddress");
        Set<String> truth = new HashSet<>();
        for (String line: ps.split("\\R")) {
            String t = line.trim();
            if (t.matches("\\d{1,3}(\\.\\d{1,3}){3}")) truth.add(t);
        }
        assumeFalse(truth.isEmpty(), "Resolve-DnsName returned no A records");
        // COMPARA CONJUNTOS: SOLAPE, NO IGUALDAD (Akamai/CDN ROTA IPs ENTRE CONSULTAS)
        engine.retainAll(truth);
        assertFalse(engine.isEmpty(), "engine A set must overlap Resolve-DnsName (engine=" + r.answers()
                + " truth=" + truth + ")");
    }

    @Test
    void randomLabelIsNxdomain() {
        assumeTrue(online(), "network unavailable");
        StringBuilder label = new StringBuilder();
        for (int i = 0; i < 12; i++) label.append((char) ('a' + ThreadLocalRandom.current().nextInt(26)));
        String name = label + ".com";
        DnsCheck.Result r = DnsCheck.query(CF, name, "A", 3000);
        // SI LA RUTA LOCAL SECUESTRA NXDOMAIN (REDIRECCION DEL ISP), NO SE PUEDE PROBAR AQUI
        assumeFalse(r.status() == DnsCheck.Status.OK && !r.answers().isEmpty(),
                "local path hijacks NXDOMAIN (" + name + " -> " + r.answers() + ")");
        assertEquals(DnsCheck.Status.NXDOMAIN, r.status(), name + " must be NXDOMAIN");
    }

    @Test
    void dnssecSignedYieldsAdFlag() {
        assumeTrue(online(), "network unavailable");
        DnsCheck.Result r = DnsCheck.queryDnssec(CF, "cloudflare.com", "A", 3000);
        assumeTrue(r.ok(), "no DO-bit response from " + CF);
        // SIN RRSIG NO HAY DNSSEC QUE OBSERVAR: LA RUTA :53 LO FILTRA (MIDDLEBOX); RRSIG PRESENTE => SE EXIGE AD
        assumeTrue(r.rrsig(), "local :53 path returns no RRSIG for a signed domain — DNSSEC stripped by a middlebox");
        assertTrue(r.ad(), "RRSIG present but AD not set — validating resolver must flag AD");
    }

    @Test
    void dnssecBogusIsServfail() {
        assumeTrue(online(), "network unavailable");
        DnsCheck.Result r = DnsCheck.queryDnssec(CF, "dnssec-failed.org", "A", 3000);
        assumeTrue(r.status() != DnsCheck.Status.TIMEOUT && r.status() != DnsCheck.Status.ERROR, "no response from " + CF);
        // RESPUESTA INYECTADA (OK CON DATOS) PARA UN DOMINIO DNSSEC-ROTO = REESCRITURA POR MIDDLEBOX EN :53
        assumeFalse(r.status() == DnsCheck.Status.OK && !r.answers().isEmpty(),
                "local :53 path injects an answer for a DNSSEC-bogus domain (middlebox rewrite): " + r.answers());
        assertEquals(DnsCheck.Status.SERVFAIL, r.status(), "dnssec-failed.org must SERVFAIL on a validating resolver");
    }

    @Test
    void ipv6ResolverTargetsTheLiteralOnPort53() throws Exception {
        // DETERMINISTA (SIN RED): EL RESOLVER APUNTA A LA DIRECCION LITERAL EN EL PUERTO 53
        SimpleResolver plain = DnsCheck.resolver(Dns.CLOUDFLARE.primary(true), 2000);
        assertEquals(InetAddress.getByName("2606:4700:4700::1111"), plain.getAddress().getAddress());
        assertEquals(53, plain.getAddress().getPort(), "resolver port must be 53");
    }

    @Test
    void cnameChainResolves() {
        assumeTrue(online(), "network unavailable");
        // www.github.com ES UN CNAME ESTABLE HACIA github.com: LA CONSULTA CNAME DEBE DEVOLVER EL DESTINO
        DnsCheck.Result r = DnsCheck.query(CF, "www.github.com", "CNAME", 3000);
        assumeTrue(r.ok(), "no CNAME response from " + CF);
        assertEquals(DnsCheck.Status.OK, r.status(), "www.github.com CNAME must resolve NOERROR");
        assertFalse(r.answers().isEmpty(), "CNAME record must be parsed and returned: " + r.answers());
    }

    @Test
    void largeTxtSurvivesTruncationViaTcp() {
        assumeTrue(online(), "network unavailable");
        // google.com TXT SUELE EXCEDER UDP Y OBLIGA AL REINTENTO TCP QUE dnsjava HACE SOLO
        DnsCheck.Result r = DnsCheck.query(CF, "google.com", "TXT", 3000);
        assumeTrue(r.ok(), "no TXT response from " + CF);
        assertFalse(r.answers().isEmpty(), "google.com TXT must return records (TCP fallback on TC)");
    }

    @Test
    void aLostDatagramIsRetriedOnceBeforeTheRecordCountsAsFailed() throws Exception {
        // DETERMINISTA (SIN RED): UN DNS LOCAL PIERDE EL PRIMER DATAGRAMA DE CADA CONSULTA; EL NOMBRE "mute" NUNCA RESPONDE
        Ip resolver = Ip.parse("127.0.0.2");
        DatagramSocket server;
        try { server = new DatagramSocket(new InetSocketAddress(resolver.inet(), 53)); }
        catch (SocketException busy) {
            assumeTrue(false, "port 53 unavailable on " + resolver);
            return;
        }
        Map<String, Integer> received = new ConcurrentHashMap<>();
        Thread responder = Thread.ofPlatform().daemon().start(() -> {
            byte[] buffer = new byte[1500];
            while (true) {
                try {
                    DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                    server.receive(packet);
                    Message query = new Message(Arrays.copyOf(packet.getData(), packet.getLength()));
                    Record question = query.getQuestion();
                    boolean dnssec = query.getOPT() != null && (query.getOPT().getFlags() & ExtendedFlags.DO) != 0;
                    String name = question.getName().toString(true);
                    if (received.merge(name + (dnssec ? " DO" : ""), 1, Integer::sum) < 2 || name.startsWith("mute")) continue;
                    Message reply = new Message(query.getHeader().getID());
                    reply.getHeader().setFlag(Flags.QR);
                    reply.addRecord(question, Section.QUESTION);
                    reply.addRecord(new ARecord(question.getName(), DClass.IN, 60, InetAddress.getByName("192.0.2.7")), Section.ANSWER);
                    byte[] wire = reply.toWire();
                    server.send(new DatagramPacket(wire, wire.length, packet.getSocketAddress()));
                } catch (IOException closed) {
                    return;
                }
            }
        });
        try {
            String lossy = "lossy-" + System.nanoTime() + ".test", mute = "mute-" + System.nanoTime() + ".test";
            DnsAggregate recovered = DnsCheck.check(resolver, lossy, List.of("A"), 400);
            assertEquals(1, recovered.ok(), "a single lost datagram must not degrade the resolver");
            assertTrue(recovered.dnssecMs() >= 0, "the DNSSEC query is retried as well");
            assertEquals(0, DnsCheck.check(resolver, mute, List.of("A"), 200).ok());
            assertEquals(Map.of(lossy, 2, lossy + " DO", 2, mute, 2, mute + " DO", 2), received,
                    "each timed-out query is retried exactly once");
        } finally {
            server.close();
            responder.join(5000);
        }
    }

    @Test
    void literalTargetsKeepTheirFamilyWithoutDns() throws Exception {
        assertEquals(4, DnsCheck.resolve("192.0.2.1").getAddress().length);
        assertEquals(16, DnsCheck.resolve("2001:db8::1").getAddress().length);
        assertEquals(Ip.parse("::ffff:192.0.2.1"), Ip.of(DnsCheck.resolve("192.0.2.1", true)));
    }
}
