package mx.nexus.diagnosis.backend.result;

// ESTADÍSTICAS Y MUESTRAS DE PING INDEPENDIENTES DEL PRODUCTOR Y DE LOS CONSUMIDORES.
public record PingStats(int last, int min, int avg, int max, int jitter, int loss, double[] series) {
    public PingStats {
        series = series.clone();
    }

    @Override
    public double[] series() {
        return series.clone();
    }
}
