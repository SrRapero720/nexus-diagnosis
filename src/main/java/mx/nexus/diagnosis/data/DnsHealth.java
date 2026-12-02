package mx.nexus.diagnosis.data;

/**
 * Salud del resolutor: NXDOMAIN, divergencia, intercepción y confianza en DNS/53, DNSSEC y DoT/DoH, con sombreado por hosts
 * y su instante de medición.
 */
public record DnsHealth(String name, Ip ip, boolean hijack, boolean divergent, boolean dns53Intercepted,
                        boolean dns53Untrusted,
                        boolean dnssecValidates, boolean dnssecEnforces, boolean dnssecProbed,
                        Probe dot, Probe doh, boolean hostsShadowed, long stamp) {
    /** Resultado de una sonda de transporte cifrado DoT o DoH, que puede quedar inconcluso. */
    public enum Probe {SUPPORTED, REFUSED, TIMEOUT, UNSUPPORTED, UNKNOWN}
}
