package mx.nexus.diagnosis.data;

/** BSS visible con SSID, BSSID, RSSI en dBm, canal y banda para analizar la congestión. */
public record WifiScan(String ssid, Mac bssid, int rssiDbm, int channel, String band) {}
