package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Identidad probable del router reunida desde la LAN y sus observaciones de seguridad.
 *
 * @param gateway IP del router
 * @param vendor fabricante con más evidencia, vacío si ninguna lo nombra
 * @param model modelo declarado por la fuente más fuerte de ese fabricante
 * @param firmware versión de firmware si alguna fuente la expuso
 * @param confidence confianza de 0 a 100 en el fabricante
 * @param evidence cada señal reunida
 * @param openPorts puertos TCP del router que aceptaron conexión
 * @param findings observaciones de seguridad
 * @param state veredicto de seguridad
 * @param summary explicación en español
 * @param at instante de la medición (epoch ms)
 */
public record FingerprintResult(Ip gateway, String vendor, String model, String firmware, int confidence,
                                List<Evidence> evidence, List<Integer> openPorts, List<Finding> findings, State state,
                                String summary, long at) {
    /** Copia defensivamente las listas y normaliza el estado nulo a neutro. */
    public FingerprintResult {
        evidence = evidence == null ? List.of() : List.copyOf(evidence);
        openPorts = openPorts == null ? List.of() : List.copyOf(openPorts);
        findings = findings == null ? List.of() : List.copyOf(findings);
        state = state == null ? State.NEUTRAL : state;
    }

    /**
     * Señal de identidad.
     *
     * @param source de dónde salió (OUI, HTTP, TLS, SNMP, UPnP, TR-064, DNS, puertos, pista de operador)
     * @param value texto observado
     * @param vendor fabricante que nombra, vacío si no nombra ninguno
     * @param weight peso de la señal en la confianza
     */
    public record Evidence(String source, String value, String vendor, int weight) {}
}
