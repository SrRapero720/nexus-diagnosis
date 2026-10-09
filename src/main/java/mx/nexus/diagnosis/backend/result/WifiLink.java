package mx.nexus.diagnosis.backend.result;

// CONEXIÓN WI-FI: SSID, BSSID, PHY, SEÑAL DE 0 A 100, TASAS RX/TX EN KILOBITS/S, SEGURIDAD, CANAL Y BANDA.
public record WifiLink(String ssid, String bssid, String phy, int signalPct, long rxKbps, long txKbps,
                       String auth, String cipher, int channel, String band) {}
