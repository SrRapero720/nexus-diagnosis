package com.nexus.diagnosis.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;

import static com.nexus.diagnosis.config.ConnectionConfig.BANDWIDTH_CLOUDFLARE;
import static com.nexus.diagnosis.config.ConnectionConfig.BANDWIDTH_IPERF_HOST;
import static com.nexus.diagnosis.config.ConnectionConfig.DNS_RESOLVERS;
import static com.nexus.diagnosis.config.ConnectionConfig.DOH_ENDPOINTS;
import static com.nexus.diagnosis.config.ConnectionConfig.PING_HOSTS;
import static com.nexus.diagnosis.config.ConnectionConfig.PROBE_TIMEOUT;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConnectionConfigTest {

    @Test
    @DisplayName("The bundled resource loads and every list is populated")
    void configLoads() {
        assertDoesNotThrow(() -> Class.forName(ConnectionConfig.class.getName()));
        assertFalse(PING_HOSTS.isEmpty(), "ping.hosts must not be empty");
        assertFalse(DNS_RESOLVERS.isEmpty(), "dns.resolvers must not be empty");
        assertFalse(DOH_ENDPOINTS.isEmpty(), "dns.doh must not be empty");
        assertNotNull(BANDWIDTH_IPERF_HOST, "bandwidth.iperf.host must be present, even empty");
    }

    @Test
    @DisplayName("Ping hosts and resolvers are literal addresses, resolvable with no DNS traffic")
    void probeTargetsAreAddresses() throws UnknownHostException {
        // LITERALES IP: getByName NO CONSULTA DNS, ASI EL TEST CORRE SIN RED
        for (String host: PING_HOSTS) assertNotNull(InetAddress.getByName(host), host);
        for (String resolver: DNS_RESOLVERS) assertNotNull(InetAddress.getByName(resolver), resolver);
    }

    @Test
    @DisplayName("Probe timeout is a positive duration")
    void probeTimeoutIsPositive() {
        assertTrue(PROBE_TIMEOUT.toMillis() > 0, "probe.timeout.ms must be positive");
    }

    @Test
    @DisplayName("DoH and bandwidth endpoints are absolute https URLs")
    void endpointsAreHttps() {
        for (URI endpoint: DOH_ENDPOINTS) {
            assertTrue(endpoint.isAbsolute(), endpoint + " must be absolute");
            assertTrue("https".equals(endpoint.getScheme()), endpoint + " must use https");
            assertNotNull(endpoint.getHost(), endpoint + " must declare a host");
        }
        assertTrue("https".equals(BANDWIDTH_CLOUDFLARE.getScheme()), BANDWIDTH_CLOUDFLARE + " must use https");
        assertNotNull(BANDWIDTH_CLOUDFLARE.getHost(), BANDWIDTH_CLOUDFLARE + " must declare a host");
    }
}
