package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Revisión de capa física y de enlace de los adaptadores físicos: velocidad y dúplex negociados, ajuste de
 * velocidad/dúplex forzado, errores y descartes medidos entre dos lecturas, y el veredicto de cada puerto y del conjunto.
 */
public record LinkReport(long at, long sampleMs, List<Port> ports, State state, String verdict) {
    /** Copia defensivamente los puertos. */
    public LinkReport {
        ports = List.copyOf(ports);
    }

    /** Medio del puerto. */
    public enum Medium {ETHERNET, WIFI}

    /** Dúplex negociado del puerto (desconocido en Wi-Fi). */
    public enum Duplex {FULL, HALF, UNKNOWN}

    /**
     * Un adaptador físico. Velocidades en bps (-1 sin dato), {@code maxBps} es la mayor velocidad que admite su
     * controlador según *SpeedDuplex (-1 si no la publica) y {@code configured} el texto del ajuste. Los contadores son
     * deltas de la muestra y las proporciones van de 0 a 1. Las tasas Wi-Fi van en kbps y valen -1 fuera de Wi-Fi.
     */
    public record Port(int ifIndex, String name, String description, Medium medium, boolean connected,
                       long txBps, long rxBps, long maxBps, Duplex duplex, String configured, boolean forced,
                       long packets, long inErrors, long outErrors, long inDiscards, long outDiscards,
                       double errorRatio, double discardRatio, String driver, int problemCode,
                       int signalPct, long rxKbps, long txKbps, String phy, State state, List<String> findings) {
        /** Copia la lista de hallazgos para que el registro sea inmutable. */
        public Port {
            findings = List.copyOf(findings);
        }
    }
}
