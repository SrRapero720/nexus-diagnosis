package com.nexus.diagnosis.data;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Estado del radio Wi-Fi: si hay interfaz WLAN, si esta conectada, la conexion actual (o null) y los BSS
 * visibles. Los metodos de congestion resumen la ocupacion de canal a partir del escaneo.
 */
public record WifiState(boolean present, boolean connected, WifiLink link, List<WifiScan> scan) {
    // HISTOGRAMA CANAL -> NUMERO DE APs VISIBLES: BASE DE LA VISTA DE CONGESTION
    public Map<Integer, Integer> channelLoad() {
        Map<Integer, Integer> m = new TreeMap<>();
        for (WifiScan s: scan) if (s.channel() > 0) m.merge(s.channel(), 1, Integer::sum);
        return m;
    }

    // APs QUE COMPARTEN UN CANAL (CO-CANAL): CUANTO MAYOR, MAS CONTENCION EN ESE CANAL
    public int coChannel(int channel) {
        int n = 0;
        for (WifiScan s: scan) if (s.channel() == channel) n++;
        return n;
    }

    // APs EN 2.4GHz FUERA DE 1/6/11: LOS QUE SE SOLAPAN Y ENSUCIAN LA BANDA
    public int overlap24() {
        int n = 0;
        for (WifiScan s: scan) {
            if ("2.4 GHz".equals(s.band()) && s.channel() != 1 && s.channel() != 6 && s.channel() != 11) n++;
        }
        return n;
    }
}
