package com.nexus.diagnosis.win;

import com.nexus.diagnosis.TestShell;
import com.nexus.diagnosis.data.WifiState;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Pruebas del binding wlanapi: la conversion canal/banda por frecuencia es determinista y se valida sola,
 * y el SSID de la conexion actual se cruza contra netsh cuando hay una interfaz WLAN asociada. Sin wifi o
 * sin asociacion, la prueba de campo se salta con mensaje en vez de fallar.
 */
class WifiTest {

    @Test
    void channelFromFrequencyIsDeterministic() {
        assertEquals(1, Wifi.channelFromKhz(2412000));
        assertEquals(6, Wifi.channelFromKhz(2437000));
        assertEquals(11, Wifi.channelFromKhz(2462000));
        assertEquals(14, Wifi.channelFromKhz(2484000));
        assertEquals(36, Wifi.channelFromKhz(5180000));
    }

    @Test
    void bandFromFrequency() {
        assertEquals("2.4 GHz", Wifi.bandFromKhz(2412000));
        assertEquals("5 GHz", Wifi.bandFromKhz(5180000));
        assertEquals("6 GHz", Wifi.bandFromKhz(5955000));
    }

    @Test
    void bssInformationElementRangesStayInsideTheReturnedList() {
        assertTrue(Wifi.validBssLayout(12_000, 8, 5_760, 222));
        assertTrue(Wifi.validBssLayout(12_000, 368, 5_624, 418));
        assertTrue(Wifi.validBssLayout(6_000, 8, 0, 0));
        assertTrue(!Wifi.validBssLayout(6_000, 8, 200, 20));
        assertTrue(!Wifi.validBssLayout(6_000, 8, 5_900, 200));
        assertTrue(!Wifi.validBssLayout(12_000, 8, 5_760, 2_325));
    }

    @Test
    void authenticationAndCipherNamesAreLocalized() {
        assertEquals("Abierta", Wifi.authName(1));
        assertEquals("Compartida", Wifi.authName(2));
        assertEquals("WPA2-Empresarial", Wifi.authName(6));
        assertEquals("Ninguna", Wifi.cipherName(0));
        assertEquals("Cifrado de grupo", Wifi.cipherName(0x100));
    }

    @Test
    void currentSsidMatchesNetsh() {
        assumeTrue(Wifi.available(), "wlanapi binding unavailable");
        WifiState st = Wifi.capture();
        assumeTrue(st.present(), "no WLAN interface present (skipped)");
        assumeTrue(st.connected() && st.link() != null, "WLAN interface present but not associated (skipped)");
        String out = TestShell.ps("netsh wlan show interfaces");
        // netsh IMPRIME UNA LINEA "SSID : nombre"; EL SSID DE LA CONEXION DEBE APARECER EN ESA SALIDA
        assertTrue(out.contains(st.link().ssid()),
                "current SSID '" + st.link().ssid() + "' must appear in netsh wlan show interfaces");
    }
}
