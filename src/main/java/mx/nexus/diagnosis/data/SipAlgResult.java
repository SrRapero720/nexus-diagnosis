package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Detección de SIP ALG: el router reescribe o descarta mensajes SIP (voz por IP) y rompe las llamadas.
 *
 * @param verdict conclusión
 * @param state veredicto visual
 * @param summary explicación en español
 * @param advice consejo en español, vacío si no hace falta
 * @param localPort puerto UDP local de la prueba (5060 si estaba libre)
 * @param received IP pública que los servidores dicen haber visto, null si ninguno la informó
 * @param probes cada petición OPTIONS enviada
 * @param at instante de la medición (epoch ms)
 */
public record SipAlgResult(Verdict verdict, State state, String summary, String advice, int localPort, Ip received,
                           List<Probe> probes, long at) {
    /** Normaliza el veredicto, el estado y los textos nulos y copia defensivamente las sondas. */
    public SipAlgResult {
        verdict = verdict == null ? Verdict.INCONCLUSIVE : verdict;
        state = state == null ? State.NEUTRAL : state;
        summary = summary == null ? "" : summary;
        advice = advice == null ? "" : advice;
        probes = probes == null ? List.of() : List.copyOf(probes);
    }

    /** Conclusión de la prueba. */
    public enum Verdict {
        DETECTED("SIP ALG detectado"), POSSIBLE("Posible SIP ALG"), CLEAN("Sin SIP ALG"), INCONCLUSIVE("Sin respuesta");

        private final String label;
        Verdict(String label) { this.label = label; }
        /** Devuelve el texto en español. */
        public String label() { return this.label; }
    }

    /**
     * Una petición OPTIONS a un servidor y lo que cambió en su respuesta.
     *
     * @param server nombre del servidor
     * @param transport UDP o TCP
     * @param port puerto del servidor
     * @param answered verdadero si llegó una respuesta final
     * @param status código SIP de la respuesta, cero sin respuesta
     * @param differences cabeceras alteradas respecto de lo enviado, en español
     */
    public record Probe(String server, String transport, int port, boolean answered, int status, List<String> differences) {
        /** Copia defensivamente las diferencias. */
        public Probe {
            differences = differences == null ? List.of() : List.copyOf(differences);
        }
    }
}
