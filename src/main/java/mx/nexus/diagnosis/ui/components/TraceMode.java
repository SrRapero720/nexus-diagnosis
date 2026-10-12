package mx.nexus.diagnosis.ui.components;

/** Modos de la tarjeta Traceroute con su icono; el orden define el de los botones del selector segmentado. */
public enum TraceMode {
    ROUTE("Ruta", Components.I_HOPS),
    HOT_VISOR("Hot visor", Components.I_HOT);

    private final String label, glyph;

    TraceMode(String label, String glyph) {
        this.label = label;
        this.glyph = glyph;
    }

    public String label() { return label; }

    public String glyph() { return glyph; }
}
