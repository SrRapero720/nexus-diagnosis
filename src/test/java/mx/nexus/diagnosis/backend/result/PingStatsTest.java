package mx.nexus.diagnosis.backend.result;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

class PingStatsTest {
    @Test
    void publishedSamplesAreIndependentFromProducersAndConsumers() {
        double[] samples = {10, -1, 30};
        PingStats stats = new PingStats(30, 10, 20, 30, 20, 33, samples);
        samples[0] = 900;
        stats.series()[2] = 700;
        assertArrayEquals(new double[]{10, -1, 30}, stats.series());
    }
}
