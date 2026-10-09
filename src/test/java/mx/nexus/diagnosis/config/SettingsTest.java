package mx.nexus.diagnosis.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.StringReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.List;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static mx.nexus.diagnosis.config.Timing.*;

// VERIFICA LOS LÍMITES PERSISTIBLES DE LOS AJUSTES SIN TOCAR EL ARCHIVO DEL USUARIO.
class SettingsTest {
    @Test
    void declaredVpnNetworksSurviveSaveAndRejectNonPrivateTargets(@TempDir Path directory) {
        Settings settings = new Settings();
        settings.vpnNetworks = "192.168.0.0/24, 10.5.0.0/24;192.168.0.0/24";
        Path file = directory.resolve("connection.properties");
        assertTrue(settings.save(file));
        assertEquals(List.of("192.168.0.0/24", "10.5.0.0/24"), Settings.load(file).vpnCidrs());
        assertEquals(settings.vpnNetworks, settings.copy().vpnNetworks);
        for (String invalid: List.of("8.8.8.8/32", "100.64.0.0/24", "192.168.0.0/0", "192.168.0.0/33", "192.168.0.x")) {
            settings.vpnNetworks = invalid;
            assertFalse(settings.validationError().isEmpty(), invalid);
        }
    }

    @Test
    void pingDefaultsToOneSecondAndConnectionChecksToFiveSeconds() {
        Settings settings = new Settings();
        assertEquals("usc-tx-p25-a10-s.kineticpanel.net", settings.pingHost);
        assertEquals(2, settings.bwRetries);
        assertEquals(1000, settings.pingIntervalMs);
        for (Timing timing: new Timing[]{GATEWAY_INTERVAL, EYE_INTERVAL, DEVICE_INTERVAL, DNS_INTERVAL})
            assertEquals(5000, settings.millis(timing));
        assertTrue(settings.millis(EYE_BUDGET) < settings.millis(EYE_INTERVAL));
    }

    @Test
    void allTimingsSurvivePropertiesSerialization() throws Exception {
        Settings source = new Settings();
        for (Timing timing: Timing.values()) source.timing(timing, timing.min());
        StringWriter text = new StringWriter();
        source.properties().store(text, "test");
        Properties properties = new Properties();
        properties.load(new StringReader(text.toString()));
        Settings restored = new Settings();
        restored.overlay(properties);
        for (Timing timing: Timing.values()) assertEquals(source.timing(timing), restored.timing(timing), timing.key());
    }

    @Test
    void malformedAndUnsafeTimesCannotDisableOrFloodTheScheduler() {
        Properties properties = new Properties();
        properties.setProperty(EYE_INTERVAL.key(), "invalid");
        properties.setProperty(GATEWAY_INTERVAL.key(), "0");
        properties.setProperty(DNS_TIMEOUT.key(), "2147483647");
        properties.setProperty(DHCP_WINDOW.key(), "1000");
        properties.setProperty(DHCP_RETRY.key(), "5000");
        Settings settings = new Settings();
        settings.overlay(properties);
        assertEquals(5, settings.timing(EYE_INTERVAL));
        assertEquals(GATEWAY_INTERVAL.initial(), settings.timing(GATEWAY_INTERVAL));
        assertEquals(DNS_TIMEOUT.initial(), settings.timing(DNS_TIMEOUT));
        assertTrue(settings.timing(DHCP_RETRY) < settings.timing(DHCP_WINDOW));
    }

    @Test
    void automaticBandwidthUsesConfiguredCooldownAndConsent() {
        Settings settings = new Settings();
        settings.bwLastRunAt = System.currentTimeMillis() - 120000;
        settings.timing(BW_AUTO_INTERVAL, 60);
        assertFalse(settings.bwAutoAllowed());
        settings.bwConsent = true;
        assertTrue(settings.bwAutoAllowed());
        settings.timing(BW_AUTO_INTERVAL, 300);
        assertFalse(settings.bwAutoAllowed());
    }

    @Test
    void copyIsolatedAndKeepsAllTimingValues() {
        Settings live = new Settings();
        live.pingHost = "192.0.2.1";
        live.bwRetries = 4;
        live.resolvers.clear();
        live.dnsRecords.clear();
        live.resolvers.add(new Settings.Resolver("local", "192.0.2.53"));
        live.dnsRecords.add("CNAME");
        live.timing(EYE_INTERVAL, 17);

        Settings draft = live.copy();
        assertEquals(4, draft.bwRetries);
        draft.pingHost = "198.51.100.1";
        draft.bwRetries = 1;
        draft.resolvers.clear();
        draft.dnsRecords.clear();
        draft.timing(EYE_INTERVAL, 23);

        assertEquals("192.0.2.1", live.pingHost);
        assertEquals(4, live.bwRetries);
        assertEquals(1, live.resolvers.size());
        assertEquals("CNAME", live.dnsRecords.get(0));
        assertEquals(17, live.timing(EYE_INTERVAL));
        assertEquals(23, draft.timing(EYE_INTERVAL));
    }

    @Test
    void explicitlyEmptyDnsPropertiesRejectTheWholeDraft() {
        Properties properties = new Properties();
        properties.setProperty("dns.resolvers", "");
        properties.setProperty("dns.records", "");
        properties.setProperty("ping.family", "garbage");
        properties.setProperty("traceroute.family", "ipv6");
        properties.setProperty("bandwidth.family", "IPv4 ");
        properties.setProperty("bandwidth.custom.protocol", "invalid");
        Settings settings = new Settings();
        settings.overlay(properties);
        assertEquals(Settings.DEFAULT_RESOLVERS, settings.resolvers);
        assertEquals(List.of("A", "AAAA", "NS"), settings.dnsRecords);
        assertEquals("IPv4", settings.pingFamily);
        assertEquals("IPv4", settings.traceFamily);
        assertEquals("IPv4", settings.bwFamily);
        assertEquals("IPERF", settings.bwCustomProtocol);
    }

    @Test
    void defaultResolversExcludeTotalplayAndExtraIpv6HostsKeepAnchors() {
        Settings source = new Settings();
        assertEquals(List.of(new Settings.Resolver("Cloudflare", "1.1.1.1"), new Settings.Resolver("Google", "8.8.8.8"),
                new Settings.Resolver("Quad9", "9.9.9.9")), source.resolvers);
        source.ipv6Hosts.add("example.com");
        Settings restored = new Settings();
        restored.overlay(source.properties());
        assertEquals(List.of("example.com"), restored.ipv6Hosts);
        assertEquals(List.of("google.com", "cloudflare.com", "wikipedia.org", "example.com"), restored.ipv6Targets());
        restored.ipv6Hosts.clear();
        assertEquals(Settings.IPV6_DEFAULT_HOSTS, restored.ipv6Targets());
        assertEquals(List.of("example.com"), source.ipv6Hosts);
    }

    @Test
    void invalidDraftsCannotWriteOrReplaceActiveSettings(@TempDir Path directory) throws Exception {
        List<Consumer<Settings>> invalid = List.of(
                settings -> settings.pingCount = -1,
                settings -> settings.pingCount = 1,
                settings -> settings.pingCount = Settings.PING_COUNT_MAX + 1,
                settings -> settings.pingIntervalMs = Settings.PING_INTERVAL_MIN - 1,
                settings -> settings.pingIntervalMs = Integer.MAX_VALUE,
                settings -> settings.pingTimeoutMs = -10,
                settings -> settings.pingTimeoutMs = Settings.PING_TIMEOUT_MAX + 1,
                settings -> settings.traceMaxHops = 0,
                settings -> settings.traceMaxHops = Settings.TRACE_HOPS_MAX + 1,
                settings -> settings.bwDurationSec = -10,
                settings -> settings.bwDurationSec = Settings.BANDWIDTH_DURATION_MAX + 1,
                settings -> settings.bwDurationSec = 15,
                settings -> settings.bwRetries = -1,
                settings -> settings.bwRetries = Settings.BANDWIDTH_RETRIES_MAX + 1,
                settings -> settings.bwRetries = Integer.MAX_VALUE,
                settings -> settings.pingHost = "",
                settings -> settings.traceHost = "999.999.999.999",
                settings -> settings.pingFamily = null,
                settings -> settings.bwCustomProtocol = null,
                settings -> settings.bwLastRunAt = -1,
                settings -> settings.wifiRefreshSeconds = 0,
                settings -> settings.wifiRefreshSeconds = 6,
                settings -> settings.dnsHostname = "https://example.com",
                settings -> settings.resolvers.clear(),
                settings -> settings.resolvers.add(null),
                settings -> settings.resolvers.add(new Settings.Resolver("Broken", "999.1.1.1")),
                settings -> settings.resolvers.add(new Settings.Resolver("Missing", "")),
                settings -> settings.resolvers.add(new Settings.Resolver("Multicast", "224.0.0.1")),
                settings -> settings.resolvers.add(new Settings.Resolver("Duplicate", "1.1.1.1")),
                settings -> settings.resolvers.add(new Settings.Resolver("Invalid;name", "192.0.2.53")),
                settings -> settings.dnsRecords.clear(),
                settings -> settings.dnsRecords.add("NOT-A-TYPE"),
                settings -> settings.dnsRecords.add(null),
                settings -> settings.ipv6Hosts.add(""),
                settings -> settings.ipv6Hosts.add("https://example.com"),
                settings -> settings.ipv6Hosts.add("1.1.1.1"),
                settings -> settings.ipv6Hosts.add("GOOGLE.COM"),
                settings -> settings.ipv6Hosts.add("example.com."),
                settings -> settings.ipv6Hosts.add(null),
                settings -> { for (int i = 0; i < Settings.IPV6_HOSTS_MAX; i++) settings.ipv6Hosts.add("probe" + i + ".example"); },
                settings -> { settings.timing(DHCP_WINDOW, 1000); settings.timing(DHCP_RETRY, 1000); },
                settings -> { settings.bwServer = Settings.BW_CUSTOM; settings.bwCustomHost = ""; },
                settings -> { settings.bwServer = Settings.BW_CUSTOM; settings.bwCustomProtocol = "HTTP"; settings.bwCustomHost = "https://example.com:99999/file"; });
        Path target = directory.resolve("settings.properties");
        String sentinel = "keep this configuration unchanged";
        Files.writeString(target, sentinel);
        Settings live = Settings.get();
        for (int i = 0; i < invalid.size(); i++) {
            Settings draft = new Settings();
            invalid.get(i).accept(draft);
            assertFalse(draft.validationError().isEmpty(), "invalid case " + i);
            assertFalse(assertDoesNotThrow(() -> draft.save(target)), "invalid case " + i);
            assertFalse(assertDoesNotThrow(() -> Settings.persistAndInstall(draft)), "invalid case " + i);
            assertFalse(assertDoesNotThrow(() -> Settings.install(draft)), "invalid case " + i);
            assertSame(live, Settings.get());
            assertEquals(sentinel, Files.readString(target));
        }
        try (var files = Files.list(directory)) { assertEquals(1, files.count()); }
        assertFalse(Settings.install(null));
        assertFalse(Settings.persistAndInstall(null));
    }

    @Test
    void corruptedPropertiesAreReplacedWithBundledDefaults(@TempDir Path directory) throws Exception {
        Path file = directory.resolve("settings.properties");
        for (String contents: List.of("dns.resolvers=\nping.host=other.example\n", "dns.records=\n",
                "dns.resolvers=" + "\\" + "uZZZZ\n", "ipv6.hosts=https://example.com\n", "ping.host=\n",
                "bandwidth.retries=-1\nping.host=other.example\n", "bandwidth.retries=6\nping.host=other.example\n",
                "ping.count=broken\nping.host=other.example\n", "bandwidth.consent=yes\n", "traceroute.family=bogus\n",
                "bandwidth.server=missing\n", "ping.count=0\n", "unknown.setting=3\n", "", "# empty\n")) {
            Files.writeString(file, contents);
            Settings loaded = assertDoesNotThrow(() -> Settings.load(file));
            assertEquals("", loaded.validationError());
            assertEquals(Settings.DEFAULT_RESOLVERS, loaded.resolvers);
            assertEquals("usc-tx-p25-a10-s.kineticpanel.net", loaded.pingHost);
            assertEquals(2, loaded.bwRetries);
            Properties restored = new Properties();
            try (var reader = Files.newBufferedReader(file)) { restored.load(reader); }
            assertEquals(new Settings().properties(), restored);
        }
    }

    @Test
    void missingFileExtractsEveryBundledDefault(@TempDir Path directory) throws Exception {
        Path file = directory.resolve("connection.properties");
        Settings loaded = Settings.load(file);
        Properties bundled = new Properties();
        try (var reader = new InputStreamReader(Settings.class.getResourceAsStream("/connection.properties"),
                StandardCharsets.UTF_8)) { bundled.load(reader); }
        assertEquals(bundled, loaded.properties());
        assertEquals("", loaded.validationError());
        assertTrue(Files.isRegularFile(file));
        assertEquals(bundled, Settings.load(file).properties());
    }

    @Test
    void validPartialFileKeepsUserOverridesAndUsesBundledDefaults(@TempDir Path directory) throws Exception {
        Path file = directory.resolve("connection.properties");
        String contents = "ping.host=example.net\nping.count=12\n";
        Files.writeString(file, contents);
        Settings loaded = Settings.load(file);
        assertEquals("example.net", loaded.pingHost);
        assertEquals(12, loaded.pingCount);
        assertEquals(new Settings().bwDurationSec, loaded.bwDurationSec);
        assertEquals(contents, Files.readString(file));
    }

    @Test
    void unwritableDestinationStillUsesDefaults(@TempDir Path directory) {
        Settings loaded = assertDoesNotThrow(() -> Settings.load(directory));
        assertEquals(new Settings().properties(), loaded.properties());
        assertTrue(Files.isDirectory(directory));
    }

    @Test
    void bandwidthRetryLimitsRoundTripAndMalformedValuesKeepDefaults(@TempDir Path directory) throws Exception {
        Path target = directory.resolve("settings.properties");
        for (int value: new int[]{Settings.BANDWIDTH_RETRIES_MIN, 2, Settings.BANDWIDTH_RETRIES_MAX}) {
            Settings source = new Settings();
            source.bwRetries = value;
            assertEquals("", source.validationError());
            assertTrue(source.save(target));
            Settings restored = Settings.load(target);
            assertEquals(value, restored.bwRetries);
            assertEquals(Integer.toString(value), restored.properties().getProperty("bandwidth.retries"));
        }
        for (String value: List.of("invalid", "", "2147483648")) {
            Files.writeString(target, "bandwidth.retries=" + value + "\n");
            Settings loaded = assertDoesNotThrow(() -> Settings.load(target));
            assertEquals(2, loaded.bwRetries);
            assertEquals("", loaded.validationError());
            assertTrue(Files.readString(target).contains("bandwidth.retries=2"));
        }
    }

    @Test
    void invalidTimingBoundsNeverReachThePropertiesFile(@TempDir Path directory) throws Exception {
        Path target = directory.resolve("settings.properties");
        Files.writeString(target, "unchanged");
        for (Timing timing: Timing.values()) {
            for (int value: new int[]{Integer.MIN_VALUE, timing.min() - 1, timing.max() + 1, Integer.MAX_VALUE}) {
                Settings settings = new Settings();
                settings.timing(timing, value);
                assertEquals(value, settings.timing(timing));
                assertFalse(settings.validationError().isEmpty(), timing.name() + "=" + value);
                assertFalse(settings.save(target));
                assertEquals("unchanged", Files.readString(target));
            }
        }
    }

    @Test
    void saveRoundTripUsesEveryTimingAndReportsWriteErrors() throws Exception {
        Settings source = new Settings();
        for (Timing timing: Timing.values()) source.timing(timing, timing.max());
        Path file = Files.createTempFile("nexus-settings-", ".properties");
        try {
            assertTrue(source.save(file));
            Properties stored = new Properties();
            try (var in = Files.newBufferedReader(file)) { stored.load(in); }
            Settings restored = new Settings();
            restored.overlay(stored);
            for (Timing timing: Timing.values()) assertEquals(source.timing(timing), restored.timing(timing));
            assertEquals(source.pingIntervalMs, restored.pingIntervalMs);
            assertEquals(source.pingTimeoutMs, restored.pingTimeoutMs);
            assertEquals(source.bwDurationSec, restored.bwDurationSec);
            assertEquals(source.dnsHostname, restored.dnsHostname);
            assertFalse(source.save(file.resolve("missing-parent").resolve("settings.properties")));
            Path targetDirectory = Files.createTempDirectory("nexus-settings-target-");
            Path sentinel = targetDirectory.resolve("sentinel");
            Files.writeString(sentinel, "keep");
            assertFalse(source.save(targetDirectory));
            assertEquals("keep", Files.readString(sentinel));
            Files.deleteIfExists(sentinel);
            Files.deleteIfExists(targetDirectory);
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    void wifiRefreshIntervalIsClampedFromOneToFiveSeconds() {
        assertEquals(1, Settings.WIFI_REFRESH_DEFAULT_SECONDS);
        assertEquals(1, Settings.clampWifiRefreshSeconds(-1));
        assertEquals(1, Settings.clampWifiRefreshSeconds(1));
        assertEquals(3, Settings.clampWifiRefreshSeconds(3));
        assertEquals(5, Settings.clampWifiRefreshSeconds(5));
        assertEquals(5, Settings.clampWifiRefreshSeconds(9));
    }

    @Test
    void iperfDurationIsEvenButHttpKeepsOddDuration() {
        assertEquals(16, Settings.normalizeBandwidthDuration(Settings.BW_QRO, "IPERF", 15));
        assertEquals(16, Settings.normalizeBandwidthDuration(Settings.BW_CUSTOM, "iPerf", 15));
        assertEquals(15, Settings.normalizeBandwidthDuration(Settings.BW_CUSTOM, "HTTP", 15));
        assertEquals(300, Settings.normalizeBandwidthDuration(Settings.BW_QRO, "IPERF", 299));
    }
}
