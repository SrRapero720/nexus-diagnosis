package mx.nexus.diagnosis.data;

// BSS VISIBLE: SSID, BSSID, RSSI EN DECIBELIOS REFERIDOS A 1 MILIVATIO, CANAL Y BANDA PARA ANALIZAR CONGESTIÓN.
public record WifiScan(String ssid, Mac bssid, int rssiDbm, int channel, String band) {}
