package mx.nexus.diagnosis.data;

/**
 * Comportamiento del NAT según RFC 5780: cómo asigna el puerto público (mapeo), a quién deja entrar (filtrado) y si
 * permite hablar con la propia IP pública (hairpinning), con su nombre clásico y la etiqueta usada por las consolas.
 *
 * @param mapping comportamiento de mapeo
 * @param filtering comportamiento de filtrado
 * @param hairpin soporte de hairpinning
 * @param classic nombre clásico de RFC 3489
 * @param gaming etiqueta estilo consola (Abierta, Moderada, Estricta)
 * @param localIp IP local del socket de prueba, null si no se midió
 * @param localPort puerto local del socket de prueba, cero si no se midió
 * @param publicIp IP pública que vio el servidor STUN, null si ninguno respondió
 * @param publicPort puerto público que vio el servidor STUN, cero si ninguno respondió
 * @param cgnat verdadero si la IP pública es del espacio compartido del operador (100.64/10)
 * @param udpBlocked verdadero si ningún servidor STUN respondió por UDP
 * @param server servidor STUN con soporte RFC 5780 que se usó, vacío si ninguno
 * @param state veredicto
 * @param summary explicación en español
 * @param at instante de la medición (epoch ms)
 */
public record NatResult(Mapping mapping, Filtering filtering, Hairpin hairpin, Classic classic, Gaming gaming,
                        Ip localIp, int localPort, Ip publicIp, int publicPort, boolean cgnat, boolean udpBlocked,
                        String server, State state, String summary, long at) {
    /** Normaliza las clasificaciones, el estado y los textos nulos. */
    public NatResult {
        mapping = mapping == null ? Mapping.UNKNOWN : mapping;
        filtering = filtering == null ? Filtering.UNKNOWN : filtering;
        hairpin = hairpin == null ? Hairpin.UNKNOWN : hairpin;
        classic = classic == null ? Classic.UNKNOWN : classic;
        gaming = gaming == null ? Gaming.UNKNOWN : gaming;
        server = server == null ? "" : server;
        state = state == null ? State.NEUTRAL : state;
        summary = summary == null ? "" : summary;
    }

    /** Mapeo: si el puerto público depende del destino al que se escribe. */
    public enum Mapping {
        NONE("Sin NAT"), ENDPOINT_INDEPENDENT("Independiente del destino"), ADDRESS_DEPENDENT("Dependiente de la dirección"),
        ADDRESS_PORT_DEPENDENT("Dependiente de la dirección y el puerto"), DEPENDENT("Dependiente del destino"),
        UNKNOWN("Sin determinar");

        private final String label;
        Mapping(String label) { this.label = label; }
        /** Devuelve el texto en español. */
        public String label() { return this.label; }
    }

    /** Filtrado: qué remitentes pueden enviar al puerto público ya abierto. */
    public enum Filtering {
        ENDPOINT_INDEPENDENT("Independiente del remitente"), ADDRESS_DEPENDENT("Dependiente de la dirección"),
        ADDRESS_PORT_DEPENDENT("Dependiente de la dirección y el puerto"), DEPENDENT("Dependiente del remitente"),
        UNKNOWN("Sin determinar");

        private final String label;
        Filtering(String label) { this.label = label; }
        /** Devuelve el texto en español. */
        public String label() { return this.label; }
    }

    /** Hairpinning: si un equipo de la red alcanza a otro a través de la IP pública. */
    public enum Hairpin {
        SUPPORTED("Compatible"), UNSUPPORTED("No compatible"), UNKNOWN("Sin determinar");

        private final String label;
        Hairpin(String label) { this.label = label; }
        /** Devuelve el texto en español. */
        public String label() { return this.label; }
    }

    /** Nombre clásico de RFC 3489. */
    public enum Classic {
        OPEN("Internet abierta"), FULL_CONE("Cono completo"), RESTRICTED_CONE("Cono restringido"),
        PORT_RESTRICTED_CONE("Cono restringido por puerto"), SYMMETRIC("Simétrico"), FIREWALL("Firewall UDP"),
        UNKNOWN("Desconocido");

        private final String label;
        Classic(String label) { this.label = label; }
        /** Devuelve el texto en español. */
        public String label() { return this.label; }
    }

    /** Etiqueta de NAT al estilo de las consolas de videojuegos. */
    public enum Gaming {
        OPEN("Abierta"), MODERATE("Moderada"), STRICT("Estricta"), UNKNOWN("Desconocida");

        private final String label;
        Gaming(String label) { this.label = label; }
        /** Devuelve el texto en español. */
        public String label() { return this.label; }
    }
}
