package com.nexus.diagnosis.data;

/**
 * Salud de un resolver: secuestro de NXDOMAIN, divergencia de respuesta frente a baselines, si valida DNSSEC
 * (bandera AD) y si lo exige (SERVFAIL ante un dominio roto), si DNS/53 fue interceptado o no es confiable,
 * y si esa medicion se puede atribuir al resolver,
 * soporte de DoT/DoH y si el hostname consultado
 * esta sombreado por el fichero hosts. {@code stamp} es el instante de la medicion en epoch-millis.
 */
public record DnsHealth(String name, String ip, boolean hijack, boolean divergent, boolean dns53Intercepted,
                        boolean dns53Untrusted,
                        boolean dnssecValidates, boolean dnssecEnforces, boolean dnssecProbed,
                        Probe dot, Probe doh, boolean hostsShadowed, long stamp) {
    /**
     * Resultado de una sonda best-effort de transporte cifrado (DoT/DoH).
     */
    public enum Probe {SUPPORTED, REFUSED, TIMEOUT, UNSUPPORTED, UNKNOWN}
}
