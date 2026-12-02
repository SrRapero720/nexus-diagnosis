package mx.nexus.diagnosis.config;

import me.srrapero720.waterconfig.ConfigSpec;
import me.srrapero720.waterconfig.WaterConfig;
import mx.nexus.diagnosis.config.NexusConfig.Background;
import mx.nexus.diagnosis.config.NexusConfig.Bandwidth;
import mx.nexus.diagnosis.config.NexusConfig.BandwidthTiming;
import mx.nexus.diagnosis.config.NexusConfig.Deep;
import mx.nexus.diagnosis.config.NexusConfig.Lookup;
import mx.nexus.diagnosis.config.NexusConfig.Draft;
import mx.nexus.diagnosis.config.NexusConfig.Entry;
import mx.nexus.diagnosis.config.NexusConfig.Group;
import mx.nexus.diagnosis.config.NexusConfig.Ipv6;
import mx.nexus.diagnosis.config.NexusConfig.Lan;
import mx.nexus.diagnosis.config.NexusConfig.Monitor;
import mx.nexus.diagnosis.config.NexusConfig.Ping;
import mx.nexus.diagnosis.config.NexusConfig.Protocol;
import mx.nexus.diagnosis.config.NexusConfig.Timeouts;
import mx.nexus.diagnosis.config.NexusConfig.Trace;
import mx.nexus.diagnosis.config.NexusConfig.Vpn;
import mx.nexus.diagnosis.config.NexusConfig.Wifi;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Endpoint;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static mx.nexus.diagnosis.config.NexusConfig.DEEP;
import static mx.nexus.diagnosis.config.NexusConfig.GROUPS;
import static mx.nexus.diagnosis.config.NexusConfig.IPV6;
import static mx.nexus.diagnosis.config.NexusConfig.MONITOR;
import static mx.nexus.diagnosis.config.NexusConfig.NAME;
import static mx.nexus.diagnosis.config.NexusConfig.PING;
import static mx.nexus.diagnosis.config.NexusConfig.TRACE;
import static org.junit.jupiter.api.Assertions.*;

// VERIFICA LA ESPECIFICACION TOML, LOS BORRADORES Y LA PERSISTENCIA DE waterconfig SIN TOCAR LA CARPETA DEL USUARIO.
class NexusConfigTest {
    @AfterEach
    void restoreDefaults() {
        WaterConfig.unloadAll();
        defaults().apply(false);
    }

    @Test
    void defaultsAreTheShippedValuesAndValidate() {
        Draft defaults = defaults();
        assertEquals("", defaults.error());
        assertEquals("usc-tx-p25-a10-s.kineticpanel.net", defaults.ping().host);
        assertEquals(1000, defaults.ping().intervalMs);
        assertEquals(2, defaults.bandwidth().retries);
        assertEquals(Endpoint.IPERF_QRO.host(), defaults.bandwidth().host);
        assertEquals(Endpoint.IPERF_PORT, defaults.bandwidth().port);
        assertEquals(Protocol.IPERF, defaults.bandwidth().protocol);
        assertEquals(Endpoint.IPERF_QRO.name(), defaults.bandwidth().label());
        assertEquals(List.of(resolver("Cloudflare", "1.1.1.1"), resolver("Google", "8.8.8.8"),
                resolver("Quad9", "9.9.9.9")), defaults.dns().resolvers);
        for (int seconds: new int[]{defaults.monitor().gatewaySec, defaults.monitor().dualStackSec,
                defaults.monitor().devicesSec}) assertEquals(5, seconds);
        assertEquals(15, defaults.monitor().dnsSec);
        assertTrue(defaults.timeouts().dualStackBudgetMs < defaults.monitor().dualStackSec * 1000L);
        // LAS PRUEBAS DE ROUTER, NAT Y TCP GENERAN TRAFICO CADA DIEZ MINUTOS. LOS EVENTOS DE WINDOWS SON UNA LECTURA LOCAL
        assertEquals(List.of(600, 600, 600, 60), List.of(defaults.monitor().tcpSec, defaults.monitor().natSec,
                defaults.monitor().routerSec, defaults.monitor().eventsSec));
        assertEquals(List.of(1500, 2500, 2500), List.of(defaults.timeouts().natMs, defaults.timeouts().sipMs, defaults.lan().upnpMs));
        assertEquals("Router, UPnP y TR-064", NexusConfig.entry("monitor.routerSec").label());
        // EL SEGUNDO PLANO ARRANCA APAGADO Y ES EL PRIMER GRUPO DEL ARCHIVO
        assertFalse(defaults.background().scanner);
        assertFalse(defaults.background().mcp);
        assertFalse(defaults.background().enabled());
        assertEquals(5, defaults.background().pingSec);
        assertEquals(5, defaults.background().traceMin);
        assertEquals("min", NexusConfig.entry("background.traceMin").unit());
        assertEquals(300, NexusConfig.entry("background.pingSec").max());
        assertEquals("Escáner persistente", NexusConfig.entry("background.scanner").label());
        assertEquals("MCP en segundo plano", NexusConfig.entry("background.mcp").label());
        assertEquals("Segundo plano", NexusConfig.group(Background.class).label());
    }

    @Test
    void groupsDescribeEveryTomlFieldWithLabelUnitAndBounds() {
        Set<String> ids = new HashSet<>();
        assertEquals(List.of("background", "ping", "traceroute", "vpn", "bandwidth", "wifi", "dns", "ipv6", "monitor", "timeouts", "lan",
                "bandwidthTiming", "deep"), GROUPS.stream().map(Group::name).toList());
        for (Group group: GROUPS) {
            assertFalse(group.label().isBlank(), group.name());
            for (Entry entry: group.entries()) {
                assertTrue(ids.add(entry.id()), entry.id());
                assertTrue(entry.id().startsWith(group.name() + "."), entry.id());
                assertFalse(entry.label().isBlank(), entry.id());
                if (entry.bounded()) assertTrue(entry.min() <= entry.max(), entry.id());
                // LOS TIEMPOS LLEVAN SU UNIDAD EN EL NOMBRE Y EN EL SUFIJO
                if (entry.id().endsWith("Ms")) assertEquals("ms", entry.unit(), entry.id());
                if (entry.id().endsWith("Sec")) assertEquals("s", entry.unit(), entry.id());
            }
        }
        assertEquals(79, ids.size());
        Entry sample = NexusConfig.entry("deep.etwSampleMs");
        assertEquals(Deep.ETW_MIN, sample.min());
        assertEquals(Deep.ETW_MAX, sample.max());
        assertEquals(2500, sample.value(DEEP));
        assertNull(NexusConfig.entry("deep.missing"));
    }

    @Test
    void copiesAreIndependentDrafts() {
        Draft live = defaults();
        live.ping().host = "192.0.2.1";
        live.dns().records = List.of("CNAME");
        live.monitor().dualStackSec = 17;
        Draft draft = live.copy();
        draft.ping().host = "198.51.100.1";
        draft.dns().records = List.of("A");
        draft.monitor().dualStackSec = 23;
        assertEquals("192.0.2.1", live.ping().host);
        assertEquals(List.of("CNAME"), live.dns().records);
        assertEquals(17, live.monitor().dualStackSec);
        assertNotSame(live.ping(), draft.ping());
        Ping copy = PING.copy();
        copy.count = 9;
        assertEquals(100, PING.count);
        assertThrows(UnsupportedOperationException.class, () -> Draft.current().dns().resolvers.clear());
    }

    @Test
    void applyPublishesOnlyValidDrafts() {
        Draft valid = Draft.current();
        valid.ping().host = "example.net";
        valid.deep().dhcpWindowMs = 1000;
        valid.deep().dhcpRetryMs = 200;
        // UN RESOLUTOR PUEDE LLEVAR VARIOS SERVIDORES, COMO LOS PROVEEDORES CONOCIDOS
        valid.dns().resolvers = List.of(Dns.CLOUDFLARE, Dns.of("Local", List.of(Ip.parse("192.0.2.53"), Ip.parse("fd00::53"))));
        valid.apply(false);
        assertEquals("example.net", PING.host);
        assertEquals(200, DEEP.dhcpRetryMs);
        assertEquals(List.of(Dns.CLOUDFLARE, Dns.of("Local", List.of(Ip.parse("192.0.2.53"), Ip.parse("fd00::53")))), NexusConfig.DNS.resolvers);

        List<Consumer<Draft>> invalid = List.of(
                draft -> draft.ping().count = 1,
                draft -> draft.ping().count = 10_001,
                draft -> draft.ping().intervalMs = 199,
                draft -> draft.ping().intervalMs = Integer.MAX_VALUE,
                draft -> draft.ping().timeoutMs = -10,
                draft -> draft.ping().host = "",
                draft -> draft.ping().host = " example.com",
                draft -> draft.ping().family = null,
                draft -> draft.trace().maxHops = 0,
                draft -> draft.trace().maxHops = 256,
                draft -> draft.trace().host = "999.999.999.999",
                draft -> draft.vpn().networks = "8.8.8.8/32",
                draft -> draft.bandwidth().durationSec = 3,
                draft -> draft.bandwidth().durationSec = 301,
                draft -> draft.bandwidth().durationSec = 15,
                draft -> draft.bandwidth().retries = -1,
                draft -> draft.bandwidth().retries = Bandwidth.RETRIES_MAX + 1,
                draft -> draft.bandwidth().protocol = null,
                draft -> draft.bandwidth().port = 0,
                draft -> draft.bandwidth().port = 65_536,
                draft -> draft.bandwidth().host = "999.1.1.1",
                draft -> draft.bandwidth().host = "",
                draft -> { draft.bandwidth().protocol = Protocol.HTTP;
                    draft.bandwidth().host = "https://example.com:99999/file"; },
                draft -> draft.bandwidth().host = "x".repeat(2049),
                draft -> draft.wifi().refreshSec = 0,
                draft -> draft.wifi().refreshSec = 6,
                draft -> draft.dns().hostname = "https://example.com",
                draft -> draft.dns().resolvers = List.of(),
                draft -> draft.dns().resolvers = Arrays.asList(resolver("Cloudflare", "1.1.1.1"), null),
                draft -> draft.dns().resolvers = List.of(resolver("Unspecified", "0.0.0.0")),
                draft -> draft.dns().resolvers = List.of(Dns.CLOUDFLARE, resolver("Mapped", "::ffff:1.0.0.1")),
                draft -> draft.dns().resolvers = List.of(Dns.of("Mixed", List.of(Ip.parse("192.0.2.53"), Ip.BROADCAST))),
                draft -> draft.dns().resolvers = List.of(resolver("x".repeat(81), "1.1.1.1")),
                draft -> draft.dns().resolvers = List.of(resolver("Multicast", "224.0.0.1")),
                draft -> draft.dns().resolvers = List.of(resolver("One", "1.1.1.1"), resolver("Two", "1.1.1.1")),
                draft -> draft.dns().resolvers = List.of(Dns.of("Twice", List.of(Ip.parse("fe80::53%4"), Ip.parse("fe80::53")))),
                draft -> draft.vpn().networks = "::ffff:10.0.0.0/104",
                draft -> draft.dns().resolvers = List.of(resolver("Invalid;name", "192.0.2.53")),
                draft -> draft.dns().records = List.of(),
                draft -> draft.dns().records = List.of("NOT-A-TYPE"),
                draft -> draft.dns().records = List.of("A", "a"),
                draft -> draft.dns().records = Arrays.asList("A", null),
                draft -> draft.ipv6().hosts = List.of(""),
                draft -> draft.ipv6().hosts = List.of("https://example.com"),
                draft -> draft.ipv6().hosts = List.of("1.1.1.1"),
                draft -> draft.ipv6().hosts = List.of("GOOGLE.COM"),
                draft -> draft.ipv6().hosts = List.of("example.com."),
                draft -> draft.ipv6().hosts = Arrays.asList("example.com", null),
                draft -> { List<String> hosts = new ArrayList<>(); for (int i = 0; i < 14; i++) hosts.add("probe" + i + ".example");
                    draft.ipv6().hosts = hosts; },
                draft -> draft.background().pingSec = 0,
                draft -> draft.background().pingSec = 301,
                draft -> draft.background().traceMin = 0,
                draft -> draft.background().traceMin = 61,
                draft -> draft.monitor().gatewaySec = 0,
                draft -> draft.monitor().natSec = 59,
                draft -> draft.monitor().eventsSec = 3601,
                draft -> draft.timeouts().sipMs = 30_001,
                draft -> draft.lan().upnpMs = 99,
                draft -> draft.timeouts().dnsMs = 60_001,
                draft -> draft.lan().portMs = 99,
                draft -> draft.bandwidthTiming().connectMs = Integer.MIN_VALUE,
                draft -> { draft.deep().dhcpWindowMs = 1000; draft.deep().dhcpRetryMs = 1000; });
        Draft before = Draft.current();
        for (int i = 0; i < invalid.size(); i++) {
            Draft draft = Draft.current();
            invalid.get(i).accept(draft);
            assertFalse(draft.error().isEmpty(), "invalid case " + i);
            assertThrows(IllegalArgumentException.class, () -> draft.apply(true), "invalid case " + i);
            assertEquals(before, Draft.current(), "invalid case " + i);
        }
    }

    @Test
    void copiesNeverObserveAHalfAppliedDraft() throws Exception {
        Draft short1 = Draft.current(), long1 = Draft.current();
        short1.deep().dhcpWindowMs = 2000;
        short1.deep().dhcpRetryMs = 1500;
        long1.deep().dhcpWindowMs = 6000;
        long1.deep().dhcpRetryMs = 5000;
        short1.apply(false);
        AtomicBoolean stop = new AtomicBoolean();
        AtomicInteger torn = new AtomicInteger();
        Thread reader = new Thread(() -> {
            while (!stop.get()) if (!DEEP.copy().error().isEmpty() || !Draft.current().error().isEmpty()) torn.incrementAndGet();
        });
        reader.start();
        try {
            for (int i = 0; i < 20_000; i++) (i % 2 == 0 ? long1 : short1).apply(false);
        } finally {
            stop.set(true);
            reader.join(5_000);
        }
        assertEquals(0, torn.get());
    }

    @Test
    void persistingWithoutTheLoadedFileFailsBeforeChangingLiveValues() {
        Draft draft = Draft.current();
        draft.ping().host = "unsaved.example";
        assertThrows(IllegalStateException.class, () -> draft.apply(true));
        assertEquals(defaults().ping().host, PING.host);
        assertFalse(NexusConfig.saved());
    }

    @Test
    void dualStackHostsAreLowerCasedWhenApplied() {
        Draft draft = Draft.current();
        draft.ipv6().hosts = List.of(" Example.COM ");
        draft.apply(false);
        assertEquals(List.of("example.com"), IPV6.hosts);
        assertThrows(UnsupportedOperationException.class, () -> IPV6.hosts.add("other.example"));
    }

    @Test
    void declaredVpnNetworksRejectNonPrivateTargets() {
        Vpn vpn = new Vpn();
        vpn.networks = "192.168.0.0/24, 10.5.0.0/24;192.168.0.0/24 fd00::60/128";
        assertEquals(List.of("192.168.0.0/24", "10.5.0.0/24", "fd00::60/128"), vpn.cidrs().stream().map(Prefix::text).toList());
        assertEquals("", vpn.error());
        for (String invalid: List.of("8.8.8.8/32", "100.64.0.0/24", "192.168.0.0/0", "192.168.0.0/33", "192.168.0.x",
                "10.0.0.0/8,10.1.0.0/16,10.2.0.0/16,10.3.0.0/16,10.4.0.0/16,10.5.0.0/16,10.6.0.0/16,10.7.0.0/16,10.8.0.0/16")) {
            vpn.networks = invalid;
            assertFalse(vpn.error().isEmpty(), invalid);
        }
    }

    @Test
    void dualStackTargetsKeepTheAnchorsFirst() {
        Ipv6 ipv6 = new Ipv6();
        assertEquals(Ipv6.ANCHORS, ipv6.targets());
        ipv6.hosts = List.of("example.com");
        assertEquals(List.of("google.com", "cloudflare.com", "wikipedia.org", "example.com"), ipv6.targets());
    }

    @Test
    void registrationWritesDefaultsAndPersistsAppliedChanges(@TempDir Path directory) throws Exception {
        NexusConfig.register(directory);
        ConfigSpec spec = WaterConfig.spec(NAME, false);
        assertNotNull(spec);
        assertTrue(spec.isLoaded());
        Path file = directory.resolve("settings.toml");
        String written = Files.readString(file);
        assertTrue(written.contains("[ping]") && written.contains("host = \"usc-tx-p25-a10-s.kineticpanel.net\""), written);
        assertTrue(written.contains("\"Cloudflare; 1.1.1.1\""), written);

        Draft runtime = Draft.current();
        runtime.trace().maxHops = 12;
        runtime.apply(false);
        assertEquals(12, TRACE.maxHops);
        assertFalse(spec.isDirty());

        Draft saved = Draft.current();
        saved.ping().host = "persisted.example";
        saved.monitor().lanMs = 2500;
        saved.dns().resolvers = List.of(resolver("Semi;colon", "192.0.2.53"));
        assertFalse(saved.error().isEmpty());
        saved.dns().resolvers = List.of(resolver("Local", "192.0.2.53"));
        saved.apply(true);
        assertEquals(2500, MONITOR.lanMs);
        String persisted = awaitFile(file, "persisted.example");
        assertTrue(persisted.contains("lanMs = 2500"), persisted);
        assertTrue(persisted.contains("maxHops = 12"), persisted);
        assertTrue(persisted.contains("\"Local; 192.0.2.53\""), persisted);
        assertTrue(NexusConfig.saved());
    }

    @Test
    void invalidFileValuesFallBackPerFieldAndBrokenGroupsReturnToDefaults(@TempDir Path directory) throws Exception {
        Path file = directory.resolve("settings.toml");
        Files.writeString(file, """
                [ping]
                host = "bad host!"
                count = 1
                [traceroute]
                maxHops = 999
                family = "ipv6"
                resolve = "maybe"
                [bandwidth]
                host = "89.187.164.1"
                port = 70000
                retries = 6
                [ipv6]
                hosts = [" Example.COM "]
                [dns]
                hostname = "valid.example"
                resolvers = ["Multicast; 224.0.0.1"]
                [deep]
                dhcpWindowMs = 1000
                dhcpRetryMs = 5000
                [unknown]
                key = 3
                """);
        NexusConfig.register(directory);
        Draft defaults = defaults();
        assertEquals(defaults.ping(), PING);
        assertEquals(defaults.trace().maxHops, TRACE.maxHops);
        assertEquals(defaults.trace().family, TRACE.family);
        assertEquals(Endpoint.IPERF_DALLAS.host(), NexusConfig.BANDWIDTH.host);
        assertEquals(defaults.bandwidth().port, NexusConfig.BANDWIDTH.port);
        assertEquals(Endpoint.IPERF_DALLAS.name(), NexusConfig.BANDWIDTH.label());
        assertEquals(defaults.bandwidth().retries, NexusConfig.BANDWIDTH.retries);
        assertEquals(defaults.dns().resolvers, NexusConfig.DNS.resolvers);
        assertEquals(defaults.dns().hostname, NexusConfig.DNS.hostname);
        assertEquals(defaults.deep().dhcpWindowMs, DEEP.dhcpWindowMs);
        assertEquals(defaults.deep().dhcpRetryMs, DEEP.dhcpRetryMs);
        assertEquals(List.of("example.com"), IPV6.hosts);
        assertThrows(UnsupportedOperationException.class, () -> NexusConfig.DNS.records.add("TXT"));
        assertEquals("", Draft.current().error());
        String repaired = awaitFile(file, "dhcpWindowMs = 4000");
        assertTrue(repaired.contains("host = \"usc-tx-p25-a10-s.kineticpanel.net\""), repaired);
        assertFalse(repaired.contains("[unknown]"), repaired);
    }

    // waterconfig GUARDA EN SU HILO TRAS UN TICK DE HASTA CINCO SEGUNDOS
    private static String awaitFile(Path file, String expected) throws Exception {
        long deadline = System.nanoTime() + 15_000_000_000L;
        String text = Files.readString(file);
        while (!text.contains(expected) && System.nanoTime() < deadline) {
            Thread.sleep(100);
            text = Files.readString(file);
        }
        assertTrue(text.contains(expected), text);
        return text;
    }

    private static Dns resolver(String name, String server) {
        return Dns.of(name, List.of(Ip.parse(server)));
    }

    static Draft defaults() {
        return new Draft(new Background(), new Ping(), new Trace(), new Vpn(), new Bandwidth(), new Wifi(), new Lookup(), new Ipv6(),
                new Monitor(), new Timeouts(), new Lan(), new BandwidthTiming(), new Deep());
    }
}
