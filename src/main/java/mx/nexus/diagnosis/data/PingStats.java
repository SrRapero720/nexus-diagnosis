package mx.nexus.diagnosis.data;

/** Estadísticas y muestras de ping independientes del productor y de los consumidores. */
public record PingStats(int last, int min, int avg, int max, int jitter, int loss, double[] series) {
    /** Copia defensivamente la serie. */
    public PingStats {
        series = series.clone();
    }

    @Override
    public double[] series() {
        return series.clone();
    }
}
