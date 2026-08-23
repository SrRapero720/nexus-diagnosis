package com.nexus.diagnosis.data;

/**
 * Un BSS visible en el escaneo: SSID, BSSID, RSSI (dBm), canal y banda; base del analisis de congestion.
 */
public record WifiScan(String ssid, String bssid, int rssiDbm, int channel, String band) {
}
