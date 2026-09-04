package com.nexus.diagnosis.config;

import org.junit.jupiter.api.Test;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static com.nexus.diagnosis.config.Timing.*;

/** Verifica los límites persistibles de los ajustes sin tocar el archivo del usuario. */
class SettingsTest {
    @Test
    void pingDefaultsToOneSecondAndConnectionChecksToFiveSeconds() {
        Settings settings = new Settings();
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
        assertEquals(1, settings.timing(GATEWAY_INTERVAL));
        assertEquals(60000, settings.timing(DNS_TIMEOUT));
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
        live.resolvers.add(new Settings.Resolver("local", "192.0.2.53"));
        live.dnsRecords.add("CNAME");
        live.timing(EYE_INTERVAL, 17);

        Settings draft = live.copy();
        draft.pingHost = "198.51.100.1";
        draft.resolvers.clear();
        draft.dnsRecords.clear();
        draft.timing(EYE_INTERVAL, 23);

        assertEquals("192.0.2.1", live.pingHost);
        assertEquals(1, live.resolvers.size());
        assertEquals("CNAME", live.dnsRecords.get(0));
        assertEquals(17, live.timing(EYE_INTERVAL));
        assertEquals(23, draft.timing(EYE_INTERVAL));
    }

    @Test
    void explicitlyEmptyDnsPropertiesClearListsAndFamiliesNormalize() {
        Properties properties = new Properties();
        properties.setProperty("dns.resolvers", "");
        properties.setProperty("dns.records", "");
        properties.setProperty("ping.family", "garbage");
        properties.setProperty("traceroute.family", "ipv6");
        properties.setProperty("bandwidth.family", "IPv4 ");
        properties.setProperty("bandwidth.custom.protocol", "invalid");
        Settings settings = new Settings();
        settings.resolvers.add(new Settings.Resolver("old", "192.0.2.53"));
        settings.dnsRecords.add("CNAME");
        settings.overlay(properties);
        assertTrue(settings.resolvers.isEmpty());
        assertTrue(settings.dnsRecords.isEmpty());
        assertEquals("IPv4", settings.pingFamily);
        assertEquals("IPv6", settings.traceFamily);
        assertEquals("IPv4", settings.bwFamily);
        assertEquals("IPERF", settings.bwCustomProtocol);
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
