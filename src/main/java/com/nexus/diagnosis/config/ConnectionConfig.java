package com.nexus.diagnosis.config;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Objetivos de sondeo empaquetados en el binario (hosts de ping, resolvers, DoH, ancho de banda y timeout).
 * Se lee una sola vez al cargar la clase; el recurso es obligatorio porque debe viajar dentro del ejecutable.
 */
public final class ConnectionConfig {
    public static final String RESOURCE = "/connection.properties";

    public static final List<String> PING_HOSTS;
    public static final List<String> DNS_RESOLVERS;
    public static final List<URI> DOH_ENDPOINTS;
    public static final URI BANDWIDTH_CLOUDFLARE;
    public static final String BANDWIDTH_IPERF_HOST;
    public static final Duration PROBE_TIMEOUT;

    static {
        Properties props = new Properties();
        try (InputStream in = ConnectionConfig.class.getResourceAsStream(RESOURCE)) {
            // AUSENCIA DEL RECURSO = ARTEFACTO MAL EMPAQUETADO, NO UN CASO DEGRADADO A TOLERAR
            if (in == null) {
                LOGGER.fatal("Bundled resource {} is missing; the artifact is incomplete", RESOURCE);
                throw new IllegalStateException("Missing bundled resource " + RESOURCE);
            }
            props.load(in);
        } catch (IOException e) {
            LOGGER.fatal("Unable to read bundled resource {}", RESOURCE, e);
            throw new IllegalStateException("Unable to read " + RESOURCE, e);
        }

        PING_HOSTS = list(props, "ping.hosts");
        DNS_RESOLVERS = list(props, "dns.resolvers");
        if (PING_HOSTS.isEmpty() || DNS_RESOLVERS.isEmpty()) {
            LOGGER.fatal("{} must declare at least one ping host and one DNS resolver", RESOURCE);
            throw new IllegalStateException("ping.hosts and dns.resolvers cannot be empty");
        }

        List<URI> doh = new ArrayList<>();
        for (String endpoint: list(props, "dns.doh")) {
            URI uri = URI.create(endpoint);
            if (!"https".equalsIgnoreCase(uri.getScheme())) {
                LOGGER.fatal("DoH endpoint {} is not https", endpoint);
                throw new IllegalStateException("DoH endpoint must be https: " + endpoint);
            }
            doh.add(uri);
        }
        DOH_ENDPOINTS = List.copyOf(doh);

        String cloudflare = props.getProperty("bandwidth.cloudflare", "").trim();
        if (cloudflare.isEmpty()) {
            LOGGER.fatal("{} must declare bandwidth.cloudflare", RESOURCE);
            throw new IllegalStateException("bandwidth.cloudflare cannot be empty");
        }
        BANDWIDTH_CLOUDFLARE = URI.create(cloudflare);

        // VACIO MIENTRAS NO EXISTAN LAS SONDAS PROPIAS DE NEXUS TELECOMM
        BANDWIDTH_IPERF_HOST = props.getProperty("bandwidth.iperf.host", "").trim();

        long timeout;
        try {
            timeout = Long.parseLong(props.getProperty("probe.timeout.ms", "").trim());
        } catch (NumberFormatException e) {
            LOGGER.fatal("probe.timeout.ms in {} is not a number", RESOURCE, e);
            throw new IllegalStateException("probe.timeout.ms must be a number", e);
        }
        if (timeout <= 0) {
            LOGGER.fatal("probe.timeout.ms in {} must be positive, got {}", RESOURCE, timeout);
            throw new IllegalStateException("probe.timeout.ms must be positive, got " + timeout);
        }
        PROBE_TIMEOUT = Duration.ofMillis(timeout);

        LOGGER.info("Connection config loaded: {} ping hosts, {} resolvers, {} DoH endpoints, {} ms timeout",
                PING_HOSTS.size(), DNS_RESOLVERS.size(), DOH_ENDPOINTS.size(), timeout);
    }

    private ConnectionConfig() {}

    // LISTA SEPARADA POR COMAS, TOLERANTE A ESPACIOS Y ENTRADAS VACIAS
    private static List<String> list(Properties props, String key) {
        String raw = props.getProperty(key, "").trim();
        if (raw.isEmpty()) return List.of();

        List<String> values = new ArrayList<>();
        for (String part: raw.split(",")) {
            String value = part.trim();
            if (!value.isEmpty()) values.add(value);
        }
        return List.copyOf(values);
    }
}
