package com.nexus.diagnosis.data;

/**
 * Conexion Wi-Fi actual: SSID, BSSID, PHY, calidad de senal (0-100), tasas rx/tx (kbps), seguridad y canal/banda.
 */
public record WifiLink(String ssid, String bssid, String phy, int signalPct, long rxKbps, long txKbps,
                       String auth, String cipher, int channel, String band) {
}
