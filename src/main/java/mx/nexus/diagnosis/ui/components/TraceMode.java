package mx.nexus.diagnosis.ui.components;

/** Modos de la tarjeta Traceroute; el orden define las posiciones del selector. */
public enum TraceMode {
    ROUTE("Ruta"),
    HOT_VISOR("Hot visor");

    private final String label;

    TraceMode(String label) { this.label = label; }

    public String label() { return label; }

    /** Modo de una posición del selector, acotada al rango válido. */
    public static TraceMode at(int index) {
        TraceMode[] modes = values();
        return modes[Math.max(0, Math.min(modes.length - 1, index))];
    }
}
