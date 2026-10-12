package mx.nexus.diagnosis.data;

// CONEXIÓN WI-FI: SSID, BSSID, PHY, SEÑAL DE 0 A 100, TASAS RX/TX EN KILOBITS/S, SEGURIDAD, CANAL Y BANDA.
public record WifiLink(String ssid, Mac bssid, String phy, int signalPct, long rxKbps, long txKbps,
                       String auth, String cipher, int channel, String band) {}
