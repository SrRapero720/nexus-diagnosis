package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.component.NetConfig.Apply;
import mx.nexus.diagnosis.component.NetConfig.Snapshot;
import mx.nexus.diagnosis.data.Adapter.Target;
import mx.nexus.diagnosis.helper.HelperProtocol.Op;
import mx.nexus.diagnosis.helper.HelperProtocol.Status;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.helper.Helper;
import mx.nexus.diagnosis.helper.HelperProtocol;
import mx.nexus.diagnosis.support.Hmac;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import mx.nexus.diagnosis.nativebridge.Iphlp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

// PRUEBAS SIN CAMBIAR ADAPTADORES NI ELEVAR: VALIDACIÓN, JSON, INTEGRIDAD HMAC, DIARIO Y SUFIJOS IPV6.
// LAS ESCRITURAS NATIVAS NO SE EJERCITAN; LAS TRANSACCIONES Y SU REVERSIÓN USAN OPERACIONES SIMULADAS.
class NetConfigTest {
    @Test
    void dadDeadlineUsesTransmitsAndRetransmitTimeWithSafeBounds() {
        assertEquals(8_000, NetConfig.dadTimeout(List.of(new Iphlp.IfRow(2, 12, 1500, 10, 3, 1_000, false, false)), 12));
        assertEquals(14_000, NetConfig.dadTimeout(List.of(new Iphlp.IfRow(2, 12, 1500, 10, 4, 3_000, false, false)), 12));
        assertEquals(15_000, NetConfig.dadTimeout(List.of(new Iphlp.IfRow(2, 12, 1500, 10, 20, 3_000, false, false)), 12));
        assertEquals(10_000, NetConfig.dadTimeout(List.of(), 12));
    }

    private static final String GUID = "{2f3a9b1c-0d4e-4f5a-8b6c-7d8e9f0a1b2c}";

    private static Apply v4(String addr, int prefix) {
        int dot = addr.lastIndexOf('.');
        String gateway = dot > 0 ? addr.substring(0, dot + 1) + '1' : "192.168.0.1";
        return new Apply(Op.SET_IPV4, 12, GUID, 4, Ip.parse(addr), Ip.parse(gateway), prefix, NetConfig.LIFETIME_INFINITE,
                NetConfig.LIFETIME_INFINITE, List.of(), "", false);
    }

    private static Apply v6(String addr, int prefix) {
        return new Apply(Op.SET_IPV6, 12, GUID, 6, Ip.parse(addr), null, prefix, NetConfig.LIFETIME_INFINITE,
                NetConfig.LIFETIME_INFINITE, List.of(), "", false);
    }

    private static Apply dns(List<String> servers) {
        return new Apply(Op.SET_DNS, 12, GUID, 0, null, null, 0, 0, 0, ips(servers), "", false);
    }

    private static Apply name(String n) {
        return new Apply(Op.SET_NAME, 12, GUID, 0, null, null, 0, 0, 0, List.of(), n, false);
    }

    private static Apply privacy(boolean enabled) {
        return NetConfig.temporaryAddresses(new Target(12, GUID), enabled);
    }

    private static Apply gateway(String address, int metric) {
        return NetConfig.ipv6Gateway(new Target(12, GUID), Ip.parse(address), metric);
    }

    private static Apply plain(Op op, int ifIndex) {
        return new Apply(op, ifIndex, GUID, 0, null, null, 0, 0, 0, List.of(), "", false);
    }

    private static List<Ip> ips(List<String> texts) {
        return texts.stream().map(Ip::parse).toList();
    }

    private static AssignedIp entry(String text) {
        return AssignedIp.parse(text);
    }

    private static AssignedIp observed(String ip, int prefix) {
        return AssignedIp.of(Ip.parse(ip), prefix);
    }

    // ===================== VALIDACION =====================

    @Test
    void validRequestsAreAccepted() {
        assertNull(NetConfig.validate(v4("192.168.10.20", 24)));
        assertNull(NetConfig.validate(v6("2001:db8::20", 64)));
        assertNull(NetConfig.validate(v6("fe80::20", 64)), "una link-local es una direccion asignable");
        assertNull(NetConfig.validate(dns(List.of("9.9.9.9", "2001:4860:4860::8888"))));
        assertNull(NetConfig.validate(dns(List.of())), "DNS vacio significa volver a automatico");
        assertNull(NetConfig.validate(privacy(false)));
        assertNull(NetConfig.validate(gateway("fe80::1", 15)));
        assertNull(NetConfig.validate(gateway("2806:2f0::1", 0)));
        assertNull(NetConfig.validate(name("NEXUS-PC1")));
        assertNull(NetConfig.validate(plain(Op.TO_DHCP, 12)));
        assertNull(NetConfig.validate(plain(Op.ADAPTER_BOUNCE, 12)));
        assertNull(NetConfig.validate(NetConfig.dhcpIpv4(new Target(12, GUID))));
    }

    @Test
    void familyMismatchIsRejected() {
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 12, GUID, 6, Ip.parse("192.168.0.5"), Ip.parse("192.168.0.1"), 24,
                0, 0, List.of(), "", false)));
        assertNotNull(NetConfig.validate(v4("2001:db8::5", 64)), "una v6 bajo SET_IPV4 no cuadra");
        assertNotNull(NetConfig.validate(v6("192.168.0.5", 24)), "una v4 bajo SET_IPV6 no cuadra");
        assertNull(gateway("192.168.0.1", 1));
        assertNull(gateway("fc00::1", 1));
        assertNull(gateway("fe80::1", 10_000));
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV6_GATEWAY, 12, GUID, 6, Ip.parse("fe80::1"), null, 10_000,
                0, 0, List.of(), "", false)));
    }

    @Test
    void unassignableAddressesAreRejected() {
        assertNotNull(NetConfig.validate(v4("0.0.0.0", 24)), "unspecified");
        assertNotNull(NetConfig.validate(v4("127.0.0.1", 8)), "loopback");
        assertNotNull(NetConfig.validate(v4("224.0.0.1", 24)), "multicast");
        assertNotNull(NetConfig.validate(v4("no-soy-una-ip", 24)), "sin direccion");
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 12, GUID, 4, Ip.parse("192.168.0.1"), Ip.parse("192.168.0.1"), 24,
                NetConfig.LIFETIME_INFINITE, NetConfig.LIFETIME_INFINITE, List.of(), "", false)),
                "una direccion no puede ocupar la puerta de enlace");
    }

    @Test
    void prefixAndLifetimeBoundsAreEnforced() {
        assertNotNull(NetConfig.validate(v4("192.168.0.5", 0)), "prefijo 0 fuera de rango");
        assertNotNull(NetConfig.validate(v4("192.168.0.5", 33)), "prefijo 33 fuera de rango");
        assertNotNull(NetConfig.validate(v6("2001:db8::5", 129)), "prefijo 129 fuera de rango");
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 12, GUID, 4, Ip.parse("192.168.0.5"), Ip.parse("192.168.0.1"), 24,
                10, 20, List.of(), "", false)),
                "preferred > valid");
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 12, GUID, 4, Ip.parse("192.168.0.5"), Ip.parse("192.168.0.1"), 24,
                0x1_0000_0000L, 0, List.of(), "", false)),
                "valid lifetime por encima de 32 bits");
    }

    @Test
    void badIfIndexIsRejected() {
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 0, GUID, 4, Ip.parse("192.168.0.5"), Ip.parse("192.168.0.1"), 24,
                0, 0, List.of(), "", false)));
        assertNotNull(NetConfig.validate(plain(Op.ADAPTER_BOUNCE, -1)));
    }

    @Test
    void computerNameCharsetAndLengthAreEnforced() {
        assertNull(NetConfig.validate(name("A")));
        assertNull(NetConfig.validate(name("host-01")));
        assertNotNull(NetConfig.validate(name("")), "vacio");
        assertNotNull(NetConfig.validate(name("0123456789abcdef")), "16 chars supera NetBIOS");
        assertNotNull(NetConfig.validate(name("-nope")), "empieza en guion");
        assertNotNull(NetConfig.validate(name("nope-")), "acaba en guion");
        assertNotNull(NetConfig.validate(name("mal nombre")), "espacio");
        assertNotNull(NetConfig.validate(name("mal.nombre")), "punto no es una etiqueta unica");
    }

    @Test
    void dnsListIsBoundedAndUnicast() {
        assertNull(NetConfig.validate(dns(List.of())), "lista vacia vuelve a automatico");
        assertNotNull(NetConfig.validate(dns(List.of("9.9.9.9", "224.0.0.1"))), "multicast no es un resolutor");
        assertNotNull(NetConfig.validate(dns(List.of("0.0.0.0"))), "sin especificar");
        assertNotNull(NetConfig.validate(dns(List.of("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
                "149.112.112.112", "94.140.14.14", "94.140.15.15", "208.67.222.222"))), "demasiados");
    }

    @Test
    void dnsAutomaticStateIsClassifiedPerFamily() {
        assertFalse(NetConfig.dnsAutomatic("9.9.9.9", false));
        assertTrue(NetConfig.dnsAutomatic("9.9.9.9", true));
        assertTrue(NetConfig.dnsAutomatic("2001:4860:4860::8888", false));
        assertFalse(NetConfig.dnsAutomatic("2001:4860:4860::8888", true));
        assertFalse(NetConfig.dnsAutomatic("9.9.9.9, 2001:4860:4860::8888", false));
        assertFalse(NetConfig.dnsAutomatic("9.9.9.9, 2001:4860:4860::8888", true));
        assertTrue(NetConfig.dnsAutomatic("", false));
    }

    // ===================== GUID / TRAVERSAL =====================

    @Test
    void ifGuidRejectsTraversalAndBadShapes() {
        assertTrue(NetConfig.validGuid(GUID));
        assertFalse(NetConfig.validGuid(null));
        assertFalse(NetConfig.validGuid("../../windows/system32"));
        assertFalse(NetConfig.validGuid("..\\..\\evil"));
        assertFalse(NetConfig.validGuid("{2f3a9b1c-0d4e-4f5a-8b6c-7d8e9f0a1b2c"), "sin llave de cierre");
        assertFalse(NetConfig.validGuid("{2f3a9b1c/0d4e/4f5a/8b6c/7d8e9f0a1b2c}"), "separador de ruta");
        assertFalse(NetConfig.validGuid("{ZZZZ9b1c-0d4e-4f5a-8b6c-7d8e9f0a1b2c}"), "no hex");
        // TODA op EXIGE UN ifGuid VALIDO: SIN EL, LA INSTANTANEA NO SE PODRIA NOMBRAR CON SEGURIDAD
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 12, "../x", 4, Ip.parse("192.168.0.5"), Ip.parse("192.168.0.1"), 24,
                0, 0, List.of(), "", false)));
    }

    // ===================== CODEC JSON DE LA PETICION =====================

    @Test
    void requestCodecRoundTripsAndRejectsNonLiterals() {
        for (Apply a: List.of(v4("192.168.10.20", 24), v6("2001:db8::20", 64),
                dns(List.of("9.9.9.9", "1.1.1.1")), name("NEXUS-PC1"), privacy(true), plain(Op.TO_DHCP, 7))) {
            assertEquals(a, NetConfig.decode(NetConfig.encode(a)), "la peticion sobrevive el ida y vuelta JSON");
        }
        assertNull(NetConfig.decode("no es json".getBytes(StandardCharsets.UTF_8)));
        // EL HELPER ES UNA FRONTERA DE CONFIANZA: UN CAMPO IP QUE NO ES LITERAL INVALIDA TODA LA PETICION
        String encoded = new String(NetConfig.encode(v4("192.168.10.20", 24)), StandardCharsets.UTF_8);
        assertNull(NetConfig.decode(encoded.replace("192.168.10.20", "192.168.010.20").getBytes(StandardCharsets.UTF_8)));
        String privacy = new String(NetConfig.encode(privacy(true)), StandardCharsets.UTF_8);
        assertNull(NetConfig.decode(privacy.replace("\"addr\":\"\"", "\"addr\":\"garbage\"").getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void dhcpBuilderCannotCarryDnsOrOtherFields() {
        assertNull(NetConfig.dhcpIpv4(null));
        assertNotNull(NetConfig.validate(new Apply(Op.TO_DHCP, 12, GUID, 0, null, null, 0, 0, 0,
                List.of(Ip.parse("1.1.1.1")), "", false)));
        assertNotNull(NetConfig.validate(new Apply(Op.TO_DHCP, 12, GUID, 0, Ip.parse("192.168.1.20"), null, 0, 0, 0,
                List.of(), "", false)));
    }

    @Test
    void targetCodecAndMatchingRejectMixedAdapters() {
        Target target = new Target(12, GUID);
        assertEquals(target, NetConfig.decodeTarget(NetConfig.encode(target)));
        assertTrue(NetConfig.targetMatches(target, v4("192.168.10.20", 24)));
        assertNull(NetConfig.targetOf(List.of(v4("192.168.10.20", 24),
                new Apply(Op.SET_DNS, 13, GUID, 0, null, null, 0, 0, 0, List.of(Ip.parse("1.1.1.1")), "", false))));
    }

    @Test
    void windowsReceivesCanonicalLiterals() {
        Apply fixed = NetConfig.staticIpv4(new Target(12, GUID), observed(" 192.168.10.20 ", 24), Ip.parse("192.168.10.1 "));
        assertNotNull(fixed);
        assertTrue(NetConfig.staticIpv4Command(fixed).containsAll(List.of("address=192.168.10.20", "gateway=192.168.10.1")));
        Apply dns = NetConfig.dnsServers(new Target(12, GUID), ips(List.of(" 1.1.1.1", "2606:4700:4700:0:0:0:0:1111")));
        assertTrue(new String(NetConfig.encode(dns), StandardCharsets.UTF_8).contains("\"dns\":\"1.1.1.1,2606:4700:4700::1111\""));
        assertEquals("fe80::1%12", NetConfig.ipv6Gateway(new Target(12, GUID), Ip.parse("FE80:0::1%12"), 15).address().text());
        // 010 SERIA 8 PARA inet_addr: UN CERO A LA IZQUIERDA NO ES UN LITERAL Y NO LLEGA A FORMAR UNA ESCRITURA
        assertNull(Ip.parse("192.168.010.20"));
        assertNull(NetConfig.staticIpv4(new Target(12, GUID), null, Ip.parse("192.168.10.1")));
    }

    @Test
    void netshCommandsCarryStaticGatewayAndRealDhcpForBothDnsStacks() {
        List<String> fixed = NetConfig.staticIpv4Command(v4("192.168.10.20", 24));
        assertTrue(fixed.contains("source=static"));
        assertTrue(fixed.contains("address=192.168.10.20"));
        assertTrue(fixed.contains("mask=255.255.255.0"));
        assertTrue(fixed.contains("gateway=192.168.10.1"));
        assertTrue(fixed.contains("store=persistent"));
        // UNA IPV4 FIJA SIN PUERTA DE ENLACE SE RESTAURA SIN INVENTAR UNA
        List<String> isolated = NetConfig.staticIpv4Command(new Apply(Op.SET_IPV4, 12, GUID, 4, Ip.parse("10.9.0.5"), null, 24,
                NetConfig.LIFETIME_INFINITE, NetConfig.LIFETIME_INFINITE, List.of(), "", false));
        assertTrue(isolated.contains("gateway=none") && isolated.stream().noneMatch(part -> part.startsWith("gwmetric")));
        assertTrue(NetConfig.dhcpIpv4Command(new Target(12, GUID)).contains("source=dhcp"));
        assertTrue(NetConfig.dhcpDnsCommand(new Target(12, GUID), false).contains("ipv4"));
        assertTrue(NetConfig.dhcpDnsCommand(new Target(12, GUID), true).contains("ipv6"));
        assertTrue(NetConfig.staticIpv6Command(v6("2001:db8::20", 64)).contains("store=persistent"));
        Apply temporary = new Apply(Op.SET_IPV6, 12, GUID, 6, Ip.parse("2001:db8::21"), null, 64,
                NetConfig.LIFETIME_INFINITE, NetConfig.LIFETIME_INFINITE, List.of(), "", true);
        assertTrue(NetConfig.staticIpv6Command(temporary).contains("store=active"));
        assertTrue(NetConfig.staticIpv6Command(v6("fe80::20%12", 64)).contains("address=fe80::20/64"));
        assertTrue(NetConfig.deleteIpv6Command(12, Ip.parse("2001:db8::20"), false).contains("store=persistent"));
        assertTrue(NetConfig.deleteIpv6Command(12, Ip.parse("2001:db8::21"), true).contains("store=active"));
        assertTrue(NetConfig.privacyCommand(false, "active").contains("state=disabled"));
        assertTrue(NetConfig.privacyCommand(false, "persistent").contains("store=persistent"));
        List<String> route = NetConfig.ipv6DefaultRouteCommand("add", 12, Ip.parse("fe80::1%12"), 15);
        assertTrue(route.containsAll(List.of("prefix=::/0", "interface=12", "nexthop=fe80::1")));
        assertTrue(NetConfig.deleteIpv6DefaultRouteCommand(12, Ip.parse("fe80::1")).contains("store=persistent"));
    }

    @Test
    void maxDnsRequestFitsTheFrameCap() {
        // 8 SERVIDORES v6 LARGOS: LA CONFIG SET_* MAS GRANDE DEBE CABER EN LA COTA DE PETICION SUBIDA A 1024
        Apply big = dns(List.of("2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111",
                "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9", "2620:119:35::35", "2620:119:53::53"));
        assertNull(NetConfig.validate(big));
        assertTrue(NetConfig.encode(big).length <= HelperProtocol.MAX_REQUEST_PAYLOAD, "la config mayor cabe en la trama");
    }

    // ===================== INSTANTANEA FIRMADA =====================

    private static Snapshot sampleSnapshot() {
        return new Snapshot(GUID, 12, "NEXUS-PC1", false, false, false, false, false, false, false, Ip.parse("192.168.10.1"), null, 0, null,
                List.of(entry("192.168.10.20/24")), List.of(entry("2001:db8::20/64")), ips(List.of("9.9.9.9")),
                ips(List.of("2001:4860:4860::8888")), List.of(), List.of(), List.of());
    }

    @Test
    void snapshotRoundTripsUnderItsHmac(@TempDir Path dir) throws IOException {
        byte[] key = NetConfig.loadOrCreateKey(dir);
        assertNotNull(key);
        Snapshot snap = sampleSnapshot();
        NetConfig.writeSnapshot(dir, snap, key);
        assertEquals(snap, NetConfig.readSnapshot(dir, GUID, key), "la instantanea firmada se relee identica");
    }

    @Test
    void snapshotCarriesBothDnsModesAndKnownPrivacy(@TempDir Path dir) throws IOException {
        Snapshot snap = new Snapshot(GUID, 12, "NEXUS-PC1", false, false, true, true, true, false, true,
                Ip.parse("192.168.10.1"), Ip.parse("fe80::1"), 15, Ip.parse("2001:db8::1"), List.of(entry("192.168.10.20/24")),
                List.of(entry("2001:db8::20/64")), ips(List.of("9.9.9.9")), List.of(), List.of(), List.of(entry("2001:db8::20/64")), List.of());
        byte[] key = NetConfig.loadOrCreateKey(dir);
        NetConfig.writeSnapshot(dir, snap, key);
        assertEquals(snap, NetConfig.readSnapshot(dir, GUID, key));
    }

    @Test
    void journalBodyKeepsItsTextFormatAndRejectsCorruptEntries() {
        String body = NetConfig.bodyJson(sampleSnapshot());
        // EL DIARIO FIRMADO CONSERVA SU FORMA DE TEXTO: "ip/longitud" Y LITERALES CANONICOS UNIDOS POR COMAS
        assertTrue(body.contains("\"v4\":\"192.168.10.20/24\"") && body.contains("\"gatewayV4\":\"192.168.10.1\"")
                && body.contains("\"gatewayV6\":\"\""), body);
        assertEquals(sampleSnapshot(), NetConfig.parseBody(body));
        assertNull(NetConfig.parseBody(body.replace("192.168.10.20/24", "999.999.999.999/24")),
                "una entrada invalida aborta toda la reversion");
        assertNull(NetConfig.parseBody(body.replace("\"dnsV4\":\"9.9.9.9\"", "\"dnsV4\":\"9.9.9.9,no-ip\"")));
    }

    @Test
    void gatewayJournalKeepsTheStateBeforeItsOwnTransaction() {
        Snapshot beforeAtoB = new Snapshot(GUID, 12, "NEXUS-PC1", false, true, true, false, true, false, true,
                Ip.parse("192.168.10.1"), Ip.parse("fe80::a"), 10, null, List.of(entry("192.168.10.20/24")), List.of(),
                List.of(), List.of(), List.of(), List.of(), List.of());
        Snapshot committedB = NetConfig.journal(beforeAtoB, List.of(gateway("fe80::b", 20)));
        assertEquals(Ip.parse("fe80::a"), committedB.gatewayV6());
        assertEquals(10, committedB.gatewayV6Metric());
        assertEquals(Ip.parse("fe80::b"), committedB.introducedGatewayV6());

        Snapshot beforeUnrelated = new Snapshot(GUID, 12, "NEXUS-PC1", false, true, true, false, true, false, true,
                Ip.parse("192.168.10.1"), Ip.parse("fe80::b"), 20, null, List.of(entry("192.168.10.20/24")), List.of(),
                List.of(), List.of(), List.of(), List.of(), List.of());
        Snapshot afterUnrelated = NetConfig.journal(beforeUnrelated, List.of(dns(List.of("1.1.1.1"))));
        assertEquals(Ip.parse("fe80::b"), afterUnrelated.gatewayV6());
        assertNull(afterUnrelated.introducedGatewayV6());

        Snapshot committedC = NetConfig.journal(beforeUnrelated, List.of(gateway("fe80::c", 30)));
        assertEquals(Ip.parse("fe80::b"), committedC.gatewayV6());
        assertEquals(20, committedC.gatewayV6Metric());
        assertEquals(Ip.parse("fe80::c"), committedC.introducedGatewayV6());
    }

    @Test
    void ipv6JournalKeepsTheStoreUsedByTemporaryAddresses() {
        Snapshot before = sampleSnapshot();
        Apply temporary = new Apply(Op.SET_IPV6, 12, GUID, 6, Ip.parse("2001:db8::31"), null, 64,
                NetConfig.LIFETIME_INFINITE, NetConfig.LIFETIME_INFINITE, List.of(), "", true);
        Apply persistent = new Apply(Op.SET_IPV6, 12, GUID, 6, Ip.parse("2001:db8::32"), null, 64,
                NetConfig.LIFETIME_INFINITE, NetConfig.LIFETIME_INFINITE, List.of(), "", false);

        Snapshot journal = NetConfig.journal(before, List.of(temporary, persistent));

        assertEquals(List.of(entry("2001:db8::31/64"), entry("2001:db8::32/64")), journal.introducedV6());
        assertEquals(List.of(entry("2001:db8::31/64")), journal.introducedTemporaryV6());
    }

    @Test
    void ipv6JournalDoesNotClaimAPreexistingAddressAsTemporary() {
        Snapshot before = sampleSnapshot();
        Apply temporary = new Apply(Op.SET_IPV6, 12, GUID, 6, Ip.parse("2001:db8::20"), null, 64,
                NetConfig.LIFETIME_INFINITE, NetConfig.LIFETIME_INFINITE, List.of(), "", true);

        Snapshot journal = NetConfig.journal(before, List.of(temporary));

        assertTrue(journal.introducedV6().isEmpty());
        assertTrue(journal.introducedTemporaryV6().isEmpty(),
                "una IPv6 previa no puede quedar como temporal introducida sin pertenecer al journal");
    }

    @Test
    void restoreSkipsOnlyMissingActiveTemporaryAddresses() {
        AssignedIp entry = entry("2001:db8::31/64");
        AssignedIp present = new AssignedIp(Ip.parse("2001:db8::31"), 64, 4, 1, 1);
        AtomicInteger deletions = new AtomicInteger();

        int missingTemporary = NetConfig.deleteIntroducedIpv6(entry, true, List.of(), () -> {
            deletions.incrementAndGet();
            return 1168;
        });
        assertEquals(0, missingTemporary);
        assertEquals(0, deletions.get(), "una temporal del almacén activo ya ausente no se vuelve a borrar");

        int presentTemporary = NetConfig.deleteIntroducedIpv6(entry, true, List.of(present), () -> {
            deletions.incrementAndGet();
            return 5;
        });
        assertEquals(5, presentTemporary, "un fallo al borrar una temporal presente no se oculta");

        int missingPersistent = NetConfig.deleteIntroducedIpv6(entry, false, List.of(), () -> {
            deletions.incrementAndGet();
            return 87;
        });
        assertEquals(87, missingPersistent, "una dirección persistente conserva la restauración estricta");
        assertEquals(2, deletions.get());
    }

    @Test
    void signedSnapshotCanFollowTheSameGuidAfterInterfaceReenumeration() {
        Snapshot moved = NetConfig.retarget(sampleSnapshot(), new Target(77, GUID));
        assertNotNull(moved);
        assertEquals(77, moved.ifIndex());
        assertEquals(sampleSnapshot().v4(), moved.v4());
        assertNull(NetConfig.retarget(sampleSnapshot(), new Target(77,
                "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}")), "otro GUID nunca hereda la instantanea");
    }

    @Test
    void tamperedSnapshotIsRejected(@TempDir Path dir) throws IOException {
        byte[] key = NetConfig.loadOrCreateKey(dir);
        Path file = NetConfig.writeSnapshot(dir, sampleSnapshot(), key);
        // UN USUARIO LOCAL EDITA EL CUERPO SIN PODER RECALCULAR LA MAC (NO CONOCE LA CLAVE): LA RELECTURA LO RECHAZA
        String tampered = Files.readString(file, StandardCharsets.UTF_8).replace("192.168.10.20", "10.6.6.6");
        Files.writeString(file, tampered, StandardCharsets.UTF_8);
        assertNull(NetConfig.readSnapshot(dir, GUID, key), "un cuerpo alterado no cuadra con la MAC");
    }

    @Test
    void snapshotUnderAWrongKeyIsRejected(@TempDir Path dir) throws IOException {
        byte[] key = NetConfig.loadOrCreateKey(dir);
        NetConfig.writeSnapshot(dir, sampleSnapshot(), key);
        byte[] wrong = new byte[Hmac.LEN];
        wrong[0] = (byte) (key[0] ^ 0xFF);
        assertNull(NetConfig.readSnapshot(dir, GUID, wrong), "otra clave no verifica la firma");
    }

    @Test
    void snapshotRejectsTraversalGuid(@TempDir Path dir) {
        byte[] key = NetConfig.loadOrCreateKey(dir);
        Snapshot bad = new Snapshot("../evil", 1, "H", true, true, true, false, false, false, false, null, null, 0, null, List.of(), List.of(),
                List.of(), List.of(), List.of(), List.of(), List.of());
        assertThrows(IOException.class, () -> NetConfig.writeSnapshot(dir, bad, key));
        assertNull(NetConfig.readSnapshot(dir, "../evil", key));
    }

    @Test
    void revertKeyPersistsAcrossCalls(@TempDir Path dir) {
        byte[] k1 = NetConfig.loadOrCreateKey(dir);
        byte[] k2 = NetConfig.loadOrCreateKey(dir);
        assertEquals(Hmac.LEN, k1.length);
        assertArrayEquals(k1, k2, "la clave se persiste, no se regenera en cada llamada");
    }

    // ===================== SUFIJO IPV6 ESTABLE =====================

    @Test
    void ipv6SuffixIsCombinedAtTheExactPrefixBit() {
        AssignedIp observed = observed("2806:2f0:71c0:f527:7700::1", 72);
        assertEquals("280602f071c0f52777", NetConfig.ipv6FixedPrefixHex(observed));
        Ip combined = NetConfig.combineIpv6Suffix(observed, "ff:0000:ffff:0000");
        assertEquals(Ip.parse("2806:2f0:71c0:f527:77ff:0:ffff:0"), combined);
        assertTrue(observed.network().contains(combined));
        assertNotNull(NetConfig.manualIpv6(new Target(12, GUID), observed, "ff:0000:ffff:0000"));
    }

    @Test
    void ipv6SuffixRoundTripsAtAlignedAndPartialPrefixes() {
        for (AssignedIp sample: List.of(observed("2001:db8:1:2:1234:5678:9abc:def0", 64),
                observed("2806:2f0:71c0:f527:77ff:0:ffff:0", 72), observed("2001:db8:1234:5678:9abc:def0:1234:5678", 73),
                observed("2001:db8::b", 127))) {
            String suffix = NetConfig.ipv6SuffixHex(sample);
            assertEquals(sample.ip(), NetConfig.combineIpv6Suffix(sample, suffix), "round-trip /" + sample.prefixLength());
        }
        assertEquals("2806:02f0:71c0:f527:77", NetConfig.colonizeIpv6Hex("280602f071c0f52777"));
        assertEquals("", NetConfig.colonizeIpv6Hex("20xz"));
    }

    @Test
    void ipv6SuffixRejectsWrongLengthOrPaddingBits() {
        assertNull(NetConfig.combineIpv6Suffix(observed("2001:db8::1", 73), "00000000000000ff"));
        assertNull(NetConfig.combineIpv6Suffix(observed("2001:db8::1", 73), "00000000000001"));
        assertNull(NetConfig.combineIpv6Suffix(observed("2001:db8::1", 72), "0000"));
    }

    @Test
    void compressedIpv6SuffixFillsTheHostWithZeros() {
        AssignedIp observed = observed("2001:db8:1:2:1234:5678:9abc:def0", 64);
        assertEquals(Ip.parse("2001:db8:1:2::ffff"), NetConfig.combineIpv6Suffix(observed, " ::FFFF "));
        assertEquals(Ip.parse("2001:db8:1:2:1::2"), NetConfig.combineIpv6Suffix(observed, "1::2"));
        assertEquals(Ip.parse("2001:db8:1:2:abcd::"), NetConfig.combineIpv6Suffix(observed, "abcd::"));
        assertEquals(Ip.parse("2001:db8:1:2::"), NetConfig.combineIpv6Suffix(observed, "::"));
        // LA ESCRITURA LLEVA LA IP TIPADA; WINDOWS RECIBE SU TEXTO CANONICO
        Apply apply = NetConfig.manualIpv6(new Target(12, GUID), observed, "::ffff");
        assertNotNull(apply);
        assertEquals("address=2001:db8:1:2::ffff/64", NetConfig.staticIpv6Command(apply).get(6));
        assertNull(NetConfig.validate(apply));
    }

    @Test
    void compressedIpv6SuffixPreservesPrefixesAtPartialHextetsAndBits() {
        String address = "2001:db8:1:2:9abc:def0:1234:5678";
        for (int prefix: new int[]{64, 72, 73, 112}) {
            Ip combined = NetConfig.combineIpv6Suffix(observed(address, prefix), "::ffff");
            assertNotNull(combined, "compressed /" + prefix);
            assertTrue(observed(address, prefix).network().contains(combined));
            assertTrue(combined.text().endsWith(":ffff"));
            assertNotNull(NetConfig.manualIpv6(new Target(12, GUID), observed(address, prefix), "::ffff"));
        }
        assertEquals(Ip.parse("2001:db8:1:2:9a00::ffff"), NetConfig.combineIpv6Suffix(observed(address, 72), "::ffff"));
        assertEquals(Ip.parse("2001:db8:1:2:9a80::ffff"), NetConfig.combineIpv6Suffix(observed(address, 73), "::ffff"));
        assertEquals(Ip.parse("2001:db8:1:2:9aff::ffff"), NetConfig.combineIpv6Suffix(observed(address, 73), "7f::ffff"));
        assertEquals(Ip.parse("2001:db8::b"), NetConfig.combineIpv6Suffix(observed("2001:db8::a", 127), "::1"));
        assertEquals(Ip.parse("2001:db8::a"), NetConfig.combineIpv6Suffix(observed("2001:db8::b", 127), "::"));
    }

    @Test
    void compressedIpv6SuffixRejectsOverflowAndMalformedSeparators() {
        String address = "2001:db8:1:2:9abc:def0:1234:5678";
        for (String suffix: List.of("1::2::3", ":::ffff", "::ffff:", ":ffff", "1:2:3:4:",
                "::10000", "::gggg", "::ffff%2", "::192.0.2.1", "1:2::3:4", "0000::0:0:0:0")) {
            assertNull(NetConfig.combineIpv6Suffix(observed(address, 64), suffix), suffix);
            assertNull(NetConfig.manualIpv6(new Target(12, GUID), observed(address, 64), suffix), suffix);
        }
        assertNull(NetConfig.combineIpv6Suffix(observed(address, 72), "100::ffff"));
        assertNull(NetConfig.combineIpv6Suffix(observed(address, 73), "80::ffff"));
        assertNull(NetConfig.combineIpv6Suffix(observed(address, 113), "::8000"));
        assertNull(NetConfig.combineIpv6Suffix(observed(address, 127), "::2"));
        assertNull(NetConfig.combineIpv6Suffix(observed(address, 128), "::"));
        assertNull(NetConfig.combineIpv6Suffix(observed("192.168.1.1", 24), "::ffff"));
    }

    @Test
    void ipv6SuffixPreservesEveryPrefixAgainstAnIntegerMask() {
        Ip address = Ip.parse("2aa5:5aa5:5aa5:5aa5:5aa5:5aa5:5aa5:5aa5");
        BigInteger bits = new BigInteger(1, address.bytes());
        for (int prefix = 1; prefix < 128; prefix++) {
            AssignedIp observed = AssignedIp.of(address, prefix);
            int hostBits = 128 - prefix;
            BigInteger hostMask = BigInteger.ONE.shiftLeft(hostBits).subtract(BigInteger.ONE);
            BigInteger fixed = bits.and(hostMask.not());
            assertEquals(fixed, new BigInteger(1, NetConfig.combineIpv6Suffix(observed, "::").bytes()), "zero host /" + prefix);
            assertEquals(fixed.add(BigInteger.ONE), new BigInteger(1, NetConfig.combineIpv6Suffix(observed, "::1").bytes()),
                    "last host bit /" + prefix);
            assertEquals(address, NetConfig.combineIpv6Suffix(observed, NetConfig.ipv6SuffixHex(observed)), "round-trip /" + prefix);
            if (hostBits > 16) {
                int firstBits = ((hostBits - 1) & 15) + 1;
                Ip highest = NetConfig.combineIpv6Suffix(observed, Integer.toHexString(1 << (firstBits - 1)) + "::");
                assertEquals(fixed.add(BigInteger.ONE.shiftLeft(hostBits - 1)), new BigInteger(1, highest.bytes()),
                        "first host bit /" + prefix);
                if (firstBits < 16)
                    assertNull(NetConfig.combineIpv6Suffix(observed, Integer.toHexString(1 << firstBits) + "::"),
                            "prefix overflow /" + prefix);
            } else if (hostBits < 16) {
                assertNull(NetConfig.combineIpv6Suffix(observed, "::" + Integer.toHexString(1 << hostBits)),
                        "prefix overflow /" + prefix);
            }
        }
        assertNull(NetConfig.manualIpv6(new Target(12, GUID), observed("2001:db8::a", 1), "::"),
                "una dirección completa de ceros no es asignable");
    }

    // ===================== TRANSACCION DEL HELPER (BACKEND FALSO, SIN ESCRITURA REAL) =====================

    @Test
    void transactionCapturesOneSnapshotAndCommitsTheWholeBatch() {
        FakeBackend backend = new FakeBackend();
        NetConfig.Begin begin = NetConfig.begin(new Target(12, GUID), backend, 5_000);
        assertNotNull(begin.transaction());
        assertEquals(1, backend.snapshots);
        assertEquals(1, backend.persists);
        assertTrue(begin.transaction().apply(v4("192.168.20.20", 24)).ok());
        assertTrue(begin.transaction().apply(dns(List.of("1.1.1.1"))).ok());
        assertTrue(begin.transaction().commit());
        assertEquals(1, backend.snapshots, "el lote no vuelve a capturar tras cada SET");
        assertEquals(2, backend.persists, "snapshot previo + diario final con direcciones introducidas");
        assertEquals(2, backend.writes);
        assertEquals(0, backend.restores);
    }

    @Test
    void partialFailureRollsBackImmediately() {
        FakeBackend backend = new FakeBackend();
        backend.failAt = 2;
        NetConfig.ConfigTransaction transaction = NetConfig.begin(new Target(12, GUID), backend, 5_000).transaction();
        assertTrue(transaction.apply(v4("192.168.20.20", 24)).ok());
        assertFalse(transaction.apply(dns(List.of("1.1.1.1"))).ok());
        assertTrue(transaction.reverted());
        assertEquals(1, backend.restores);
    }

    @Test
    void failedPostWriteVerificationIncludesTheChangeInRollback() {
        FakeBackend backend = new FakeBackend();
        backend.failAt = 1;
        backend.changedOnFailure = true;
        NetConfig.ConfigTransaction transaction = NetConfig.begin(new Target(12, GUID), backend, 5_000).transaction();

        Apply written = v6("fe80::14", 64);
        assertFalse(transaction.apply(written).ok());

        assertEquals(List.of(written), backend.restoredApplied,
                "una escritura hecha antes de fallar su verificacion debe formar parte del rollback");
    }

    @Test
    void targetMismatchRollsBackInsteadOfWritingAnotherAdapter() {
        FakeBackend backend = new FakeBackend();
        NetConfig.ConfigTransaction transaction = NetConfig.begin(new Target(12, GUID), backend, 5_000).transaction();
        Apply other = new Apply(Op.SET_DNS, 13, GUID, 0, null, null, 0, 0, 0, List.of(Ip.parse("1.1.1.1")), "", false);
        assertFalse(transaction.apply(other).ok());
        assertEquals(0, backend.writes);
        assertEquals(1, backend.restores);
    }

    @Test
    void watchdogAndPipeCloseBothRollbackAPendingTransaction() throws Exception {
        FakeBackend expiredBackend = new FakeBackend();
        NetConfig.ConfigTransaction expired = NetConfig.begin(new Target(12, GUID), expiredBackend, 1).transaction();
        Thread.sleep(10);
        assertTrue(expired.rollbackIfExpired());
        assertEquals(1, expiredBackend.restores);

        FakeBackend eofBackend = new FakeBackend();
        NetConfig.ConfigTransaction pending = NetConfig.begin(new Target(12, GUID), eofBackend, 5_000).transaction();
        Helper.ConfigSession session = new Helper.ConfigSession();
        assertTrue(session.begin(pending));
        session.close("EOF de prueba");
        assertTrue(pending.reverted());
        assertEquals(1, eofBackend.restores);
    }

    @Test
    void handleRejectsGarbageAndOpMismatchBeforeAnyWrite() {
        FakeBackend backend = new FakeBackend();
        NetConfig.ConfigTransaction transaction = NetConfig.begin(new Target(12, GUID), backend, 5_000).transaction();
        assertEquals(Status.BAD_REQUEST, NetConfig.handle(transaction, Op.SET_IPV4,
                "no json".getBytes(StandardCharsets.UTF_8)).status());
        assertEquals(Status.BAD_REQUEST, NetConfig.handle(transaction, Op.SET_IPV4,
                NetConfig.encode(dns(List.of("9.9.9.9")))).status());
        assertEquals(0, backend.writes);
        transaction.rollback("fin de prueba");
    }

    @Test
    void unknownPrivacyStateRefusesTheTransactionBeforeWriting() {
        FakeBackend backend = new FakeBackend();
        NetConfig.ConfigTransaction transaction = NetConfig.begin(new Target(12, GUID), backend, 5_000).transaction();
        assertFalse(transaction.apply(privacy(false)).ok());
        assertEquals(0, backend.writes);
        assertEquals(1, backend.restores);
    }

    // ===================== FLAGS DE DNS =====================

    @Test
    void dnsFlagsMatchTheSdk() {
        // NAMESERVER=0x0002 (NO 0x0001, QUE ES DNS_SETTING_IPV6); v6 = NAMESERVER|IPV6 = 0x0003. UN 0x1 SUELTO HARIA
        // QUE SetInterfaceDnsSettings IGNORE NameServer Y FINJA EXITO SIN APLICAR NADA
        assertEquals(0x0002L, NetConfig.dnsFlags(false), "v4 usa NAMESERVER=0x0002");
        assertEquals(0x0003L, NetConfig.dnsFlags(true), "v6 usa NAMESERVER|IPV6=0x0003");
    }

    // ===================== GUARDA DE DUEÑO DEL DIRECTORIO DE REVERSION (EoP LOCAL) =====================

    @Test
    void trustedOwnerSidGatesTheRevertDir() {
        assertTrue(NetConfig.trustedOwnerSid("S-1-5-18"), "Local System es de confianza");
        assertTrue(NetConfig.trustedOwnerSid("S-1-5-32-544"), "Builtin Administrators es de confianza");
        assertFalse(NetConfig.trustedOwnerSid("S-1-5-21-1004336348-1177238915-682003330-1001"), "un usuario local no");
        assertFalse(NetConfig.trustedOwnerSid("S-1-1-0"), "Everyone no");
        assertFalse(NetConfig.trustedOwnerSid(null), "sin dueño legible: fail-closed");
        assertFalse(NetConfig.trustedOwnerSid(""));
    }

    private static final class FakeBackend implements NetConfig.Backend {
        int snapshots, persists, writes, restores, failAt = -1;
        boolean changedOnFailure;
        List<Apply> restoredApplied = List.of();

        @Override public Snapshot snapshot(Target target) {
            snapshots++;
            return sampleSnapshot();
        }

        @Override public boolean persist(Snapshot snapshot) {
            persists++;
            return true;
        }

        @Override public NetConfig.Write apply(Target target, Apply apply) {
            writes++;
            boolean ok = writes != failAt;
            NetConfig.ApplyResult result = new NetConfig.ApplyResult(apply.op(), ok, ok ? 0 : 5,
                    ok ? "aplicado" : "fallo simulado");
            return new NetConfig.Write(result, ok || changedOnFailure);
        }

        @Override public NetConfig.ApplyResult restore(Snapshot snapshot, List<Apply> applied) {
            restores++;
            restoredApplied = List.copyOf(applied);
            return new NetConfig.ApplyResult(Op.REVERT_CONFIG, true, 0, "restaurado");
        }
    }
}
