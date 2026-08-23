package com.nexus.diagnosis.net;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.nexus.diagnosis.net.HelperProtocol.Op;
import com.nexus.diagnosis.net.HelperProtocol.Status;
import com.nexus.diagnosis.net.NetConfig.Apply;
import com.nexus.diagnosis.net.NetConfig.DhcpPlan;
import com.nexus.diagnosis.net.NetConfig.Snapshot;
import com.nexus.diagnosis.net.NetConfig.Target;
import com.nexus.diagnosis.win.Iphlp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pruebas puras de la ruta de escritura SIN tocar un adaptador vivo ni elevar: validacion de campos, codec JSON
 * de la peticion, integridad HMAC de la instantanea (ida/vuelta y rechazo de fichero adulterado), TO_DHCP
 * conservando los DNS y el replay que revalida. Las llamadas nativas de escritura quedan sin ejercitar (solo
 * comprobadas en compilacion): las pruebas del punto de entrada del helper o rechazan antes de la barrera de
 * elevacion o se saltan si el runner corre elevado, de modo que jamas se aplica un SET real.
 */
class NetConfigTest {
    @Test
    void dadDeadlineUsesTransmitsAndRetransmitTimeWithSafeBounds() {
        assertEquals(8_000, NetConfig.dadTimeout(List.of(new Iphlp.IfRow(2, 12, 1500, 10, 3, 1_000)), 12));
        assertEquals(14_000, NetConfig.dadTimeout(List.of(new Iphlp.IfRow(2, 12, 1500, 10, 4, 3_000)), 12));
        assertEquals(15_000, NetConfig.dadTimeout(List.of(new Iphlp.IfRow(2, 12, 1500, 10, 20, 3_000)), 12));
        assertEquals(10_000, NetConfig.dadTimeout(List.of(), 12));
    }


    private static final String GUID = "{2f3a9b1c-0d4e-4f5a-8b6c-7d8e9f0a1b2c}";

    private static Apply v4(String addr, int prefix) {
        int dot = addr.lastIndexOf('.');
        String gateway = dot > 0 ? addr.substring(0, dot + 1) + '1' : "192.168.0.1";
        return new Apply(Op.SET_IPV4, 12, GUID, 4, addr, gateway, prefix, NetConfig.LIFETIME_INFINITE,
                NetConfig.LIFETIME_INFINITE, List.of(), "");
    }

    private static Apply v6(String addr, int prefix) {
        return new Apply(Op.SET_IPV6, 12, GUID, 6, addr, "", prefix, NetConfig.LIFETIME_INFINITE,
                NetConfig.LIFETIME_INFINITE, List.of(), "");
    }

    private static Apply dns(List<String> servers) {
        return new Apply(Op.SET_DNS, 12, GUID, 0, "", "", 0, 0, 0, servers, "");
    }

    private static Apply name(String n) {
        return new Apply(Op.SET_NAME, 12, GUID, 0, "", "", 0, 0, 0, List.of(), n);
    }

    // ===================== VALIDACION =====================

    @Test
    void validRequestsAreAccepted() {
        assertNull(NetConfig.validate(v4("192.168.10.20", 24)));
        assertNull(NetConfig.validate(v6("2001:db8::20", 64)));
        assertNull(NetConfig.validate(v6("fe80::20", 64)), "una link-local es una direccion asignable");
        assertNull(NetConfig.validate(dns(List.of("9.9.9.9", "2001:4860:4860::8888"))));
        assertNull(NetConfig.validate(name("NEXUS-PC1")));
        assertNull(NetConfig.validate(new Apply(Op.TO_DHCP, 12, GUID, 0, "", "", 0, 0, 0, List.of(), "")));
        assertNull(NetConfig.validate(new Apply(Op.ADAPTER_BOUNCE, 12, GUID, 0, "", "", 0, 0, 0, List.of(), "")));
    }

    @Test
    void familyMismatchIsRejected() {
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 12, GUID, 6, "192.168.0.5", "192.168.0.1", 24,
                0, 0, List.of(), "")));
        assertNotNull(NetConfig.validate(v4("2001:db8::5", 64)), "una v6 bajo SET_IPV4 no cuadra");
        assertNotNull(NetConfig.validate(v6("192.168.0.5", 24)), "una v4 bajo SET_IPV6 no cuadra");
    }

    @Test
    void unassignableAddressesAreRejected() {
        assertNotNull(NetConfig.validate(v4("0.0.0.0", 24)), "unspecified");
        assertNotNull(NetConfig.validate(v4("127.0.0.1", 8)), "loopback");
        assertNotNull(NetConfig.validate(v4("224.0.0.1", 24)), "multicast");
        assertNotNull(NetConfig.validate(v4("no-soy-una-ip", 24)), "no literal");
    }

    @Test
    void prefixAndLifetimeBoundsAreEnforced() {
        assertNotNull(NetConfig.validate(v4("192.168.0.5", 0)), "prefijo 0 fuera de rango");
        assertNotNull(NetConfig.validate(v4("192.168.0.5", 33)), "prefijo 33 fuera de rango");
        assertNotNull(NetConfig.validate(v6("2001:db8::5", 129)), "prefijo 129 fuera de rango");
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 12, GUID, 4, "192.168.0.5", "192.168.0.1", 24,
                10, 20, List.of(), "")),
                "preferred > valid");
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 12, GUID, 4, "192.168.0.5", "192.168.0.1", 24,
                0x1_0000_0000L, 0, List.of(), "")),
                "valid lifetime por encima de 32 bits");
    }

    @Test
    void badIfIndexIsRejected() {
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 0, GUID, 4, "192.168.0.5", "192.168.0.1", 24,
                0, 0, List.of(), "")));
        assertNotNull(NetConfig.validate(new Apply(Op.ADAPTER_BOUNCE, -1, GUID, 0, "", "", 0, 0, 0, List.of(), "")));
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
    void dnsListIsBoundedAndWellFormed() {
        assertNotNull(NetConfig.validate(dns(List.of())), "lista vacia");
        assertNotNull(NetConfig.validate(dns(List.of("9.9.9.9", "no-ip"))), "servidor malformado");
        assertNotNull(NetConfig.validate(dns(List.of("1", "2", "3", "4", "5", "6", "7", "8", "9"))), "demasiados");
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
        assertNotNull(NetConfig.validate(new Apply(Op.SET_IPV4, 12, "../x", 4, "192.168.0.5", "192.168.0.1", 24,
                0, 0, List.of(), "")));
    }

    // ===================== CODEC JSON DE LA PETICION =====================

    @Test
    void requestCodecRoundTrips() {
        for (Apply a: List.of(v4("192.168.10.20", 24), v6("2001:db8::20", 64),
                dns(List.of("9.9.9.9", "1.1.1.1")), name("NEXUS-PC1"),
                new Apply(Op.TO_DHCP, 7, GUID, 0, "", "", 0, 0, 0, List.of(), ""))) {
            assertEquals(a, NetConfig.decode(NetConfig.encode(a)), "la peticion sobrevive el ida y vuelta JSON");
        }
        assertNull(NetConfig.decode("no es json".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void targetCodecAndMatchingRejectMixedAdapters() {
        Target target = new Target(12, GUID);
        assertEquals(target, NetConfig.decodeTarget(NetConfig.encode(target)));
        assertTrue(NetConfig.targetMatches(target, v4("192.168.10.20", 24)));
        assertNull(NetConfig.targetOf(List.of(v4("192.168.10.20", 24),
                new Apply(Op.SET_DNS, 13, GUID, 0, "", "", 0, 0, 0, List.of("1.1.1.1"), ""))));
    }

    @Test
    void netshCommandsCarryStaticGatewayAndRealDhcpForBothDnsStacks() {
        List<String> fixed = NetConfig.staticIpv4Command(v4("192.168.10.20", 24));
        assertTrue(fixed.contains("source=static"));
        assertTrue(fixed.contains("address=192.168.10.20"));
        assertTrue(fixed.contains("mask=255.255.255.0"));
        assertTrue(fixed.contains("gateway=192.168.10.1"));
        assertTrue(fixed.contains("store=persistent"));
        assertTrue(NetConfig.dhcpIpv4Command(new Target(12, GUID)).contains("source=dhcp"));
        assertTrue(NetConfig.dhcpDnsCommand(new Target(12, GUID), false).contains("ipv4"));
        assertTrue(NetConfig.dhcpDnsCommand(new Target(12, GUID), true).contains("ipv6"));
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
        return new Snapshot(GUID, 12, "NEXUS-PC1", false, false, "192.168.10.1", "",
                List.of("192.168.10.20/24"), List.of("2001:db8::20/64"), List.of("9.9.9.9"),
                List.of("2001:4860:4860::8888"), List.of(), List.of());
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
        Snapshot bad = new Snapshot("../evil", 1, "H", true, true, "", "", List.of(), List.of(), List.of(),
                List.of(), List.of(), List.of());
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

    // ===================== TO_DHCP CONSERVA DNS =====================

    @Test
    void toDhcpPreservesDnsByDefault() {
        DhcpPlan plan = NetConfig.toDhcp(sampleSnapshot(), false);
        assertTrue(plan.staticRemoved(), "se quitan las direcciones estaticas");
        assertFalse(plan.dnsReset());
        assertEquals(List.of("9.9.9.9", "2001:4860:4860::8888"), plan.preservedDns(), "los DNS se conservan");
    }

    @Test
    void toDhcpCanResetDnsForHardening() {
        DhcpPlan plan = NetConfig.toDhcp(sampleSnapshot(), true);
        assertTrue(plan.staticRemoved());
        assertTrue(plan.dnsReset());
        assertTrue(plan.preservedDns().isEmpty(), "el reinicio de DNS no conserva ningun resolutor");
    }

    @Test
    void toDhcpDropsMalformedPreservedDns() {
        Snapshot s = new Snapshot(GUID, 12, "H", true, true, "", "", List.of(), List.of(),
                List.of("9.9.9.9", "no-ip"), List.of(), List.of(), List.of());
        assertEquals(List.of("9.9.9.9"), NetConfig.toDhcp(s, false).preservedDns(),
                "no se propaga un DNS invalido desde un fichero que un usuario local pudo tocar");
    }

    // ===================== REPLAY REVALIDA =====================

    @Test
    void replayPlanRebuildsAndRevalidates() {
        List<Apply> plan = NetConfig.replayPlan(sampleSnapshot());
        assertNotNull(plan);
        assertEquals(4, plan.size(), "1 v4 + 1 v6 + DNS + nombre");
        assertEquals(Op.SET_IPV4, plan.get(0).op());
        assertEquals(Op.SET_IPV6, plan.get(1).op());
        assertEquals(Op.SET_DNS, plan.get(2).op());
        assertEquals(Op.SET_NAME, plan.get(3).op());
    }

    @Test
    void replayPlanRejectsACorruptSnapshot() {
        Snapshot bad = new Snapshot(GUID, 12, "H", false, false, "192.168.0.1", "",
                List.of("999.999.999.999/24"), List.of(), List.of(), List.of(), List.of(), List.of());
        assertNull(NetConfig.replayPlan(bad), "una entrada invalida aborta toda la reversion");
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
    void targetMismatchRollsBackInsteadOfWritingAnotherAdapter() {
        FakeBackend backend = new FakeBackend();
        NetConfig.ConfigTransaction transaction = NetConfig.begin(new Target(12, GUID), backend, 5_000).transaction();
        Apply other = new Apply(Op.SET_DNS, 13, GUID, 0, "", "", 0, 0, 0, List.of("1.1.1.1"), "");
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
    void realAdapterRejectsABogusIfIndex() {
        // Iphlp.adapters() ES SOLO LECTURA; UN ifIndex ABSURDO NO PERTENECE A NINGUN ADAPTADOR (VACIO O NO)
        assertFalse(NetConfig.realAdapter(Integer.MAX_VALUE, 4));
        assertFalse(NetConfig.realAdapter(0, 4));
    }

    // ===================== FLAGS DE DNS (REGRESION DEL FALLO CLASE WFP-C1) =====================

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

        @Override public Snapshot snapshot(Target target) {
            snapshots++;
            return sampleSnapshot();
        }

        @Override public boolean persist(Snapshot snapshot) {
            persists++;
            return true;
        }

        @Override public NetConfig.ApplyResult apply(Target target, Apply apply) {
            writes++;
            boolean ok = writes != failAt;
            return new NetConfig.ApplyResult(apply.op(), ok, ok ? 0 : 5, ok ? "aplicado" : "fallo simulado");
        }

        @Override public NetConfig.ApplyResult restore(Snapshot snapshot, List<Apply> applied) {
            restores++;
            return new NetConfig.ApplyResult(Op.REVERT_CONFIG, true, 0, "restaurado");
        }
    }
}
