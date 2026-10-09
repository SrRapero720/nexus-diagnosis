package mx.nexus.diagnosis.backend.result;

// SALUD DEL RESOLUTOR: NXDOMAIN, DIVERGENCIA, INTERCEPCIÓN/CONFIANZA DNS/53, DNSSEC ATRIBUIBLE Y DOT/DOH.
// INCLUYE SOMBREADO POR HOSTS Y EL INSTANTE DE MEDICIÓN EN MILISEGUNDOS DESDE EPOCH.
public record DnsHealth(String name, String ip, boolean hijack, boolean divergent, boolean dns53Intercepted,
                        boolean dns53Untrusted,
                        boolean dnssecValidates, boolean dnssecEnforces, boolean dnssecProbed,
                        Probe dot, Probe doh, boolean hostsShadowed, long stamp) {
    // RESULTADO DE UNA SONDA DE TRANSPORTE CIFRADO DOT/DOH QUE PUEDE QUEDAR INCONCLUSA.
    public enum Probe {SUPPORTED, REFUSED, TIMEOUT, UNSUPPORTED, UNKNOWN}
}
