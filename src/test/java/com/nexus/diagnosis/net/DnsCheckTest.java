package com.nexus.diagnosis.net;

import com.nexus.diagnosis.TestShell;
import java.net.InetAddress;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;

import org.junit.jupiter.api.Test;

import org.xbill.DNS.SimpleResolver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifica el motor DNS (dnsjava) contra 1.1.1.1 como verdad de campo: resolucion A comparada con
 * Resolve-DnsName, NXDOMAIN de una etiqueta inexistente, bandera AD de un dominio firmado y SERVFAIL de un
 * dominio con DNSSEC roto. Todas las pruebas dependientes de red se saltan con mensaje cuando no hay salida.
 */
class DnsCheckTest {
    private static final String CF = "1.1.1.1";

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
    void ipv6ResolverBracketHandling() throws Exception {
        // DETERMINISTA (SIN RED): EL LITERAL IPv6 CON Y SIN CORCHETES APUNTA A LA MISMA DIRECCION EN :53
        SimpleResolver bracketed = DnsCheck.resolver("[2606:4700:4700::1111]", 2000);
        SimpleResolver plain = DnsCheck.resolver("2606:4700:4700::1111", 2000);
        InetAddress expected = InetAddress.getByName("2606:4700:4700::1111");
        assertEquals(expected, bracketed.getAddress().getAddress(), "brackets must be stripped before resolving");
        assertEquals(expected, plain.getAddress().getAddress());
        assertEquals(53, bracketed.getAddress().getPort(), "resolver port must be 53");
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
}
