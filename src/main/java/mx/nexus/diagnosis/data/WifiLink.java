package mx.nexus.diagnosis.data;

/** Conexión Wi-Fi con SSID, BSSID, PHY, señal de 0 a 100, tasas RX y TX en kilobits por segundo, seguridad, canal y banda. */
public record WifiLink(String ssid, Mac bssid, String phy, int signalPct, long rxKbps, long txKbps,
                       String auth, String cipher, int channel, String band) {}
