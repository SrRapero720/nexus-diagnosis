package mx.nexus.diagnosis.backend.result;

// BSS VISIBLE: SSID, BSSID, RSSI EN DECIBELIOS REFERIDOS A 1 MILIVATIO, CANAL Y BANDA PARA ANALIZAR CONGESTIÓN.
public record WifiScan(String ssid, String bssid, int rssiDbm, int channel, String band) {}
