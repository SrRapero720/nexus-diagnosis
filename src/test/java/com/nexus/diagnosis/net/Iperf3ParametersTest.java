package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica la serializacion de parametros compatible con servidores iperf3 3.16. */
class Iperf3ParametersTest {
    @Test
    void reverseIsOnlySentForDownload() {
        String download = Iperf3.parameters(7, true);
        String upload = Iperf3.parameters(7, false);

        assertTrue(download.contains("\"reverse\":true"));
        assertFalse(upload.contains("\"reverse\""), "iperf3 3.16 treats a present reverse key as enabled");
    }
}
