package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import mx.nexus.diagnosis.data.WifiInterface;
import mx.nexus.diagnosis.data.WifiNetwork;
import mx.nexus.diagnosis.data.WifiProfile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifica el control Wi-Fi: el XML de perfil que se genera, su lectura sin clave, la fila nativa de red disponible y,
 * en este equipo, la lectura de interfaces, redes y perfiles contra netsh. Ninguna prueba conecta, guarda ni borra.
 */
@DisplayName("Control Wi-Fi")
public class WifiControlTest {
    @Nested
    @DisplayName("Perfiles")
    class Profiles {
        @Test
        @DisplayName("Un perfil WPA2 lleva SSID en hexadecimal, frase de paso y escapes XML")
        void wpa2ProfileEscapesAndCarriesHex() {
            String xml = Wifi.profileXml("Café & <Casa>", "clave'segura\"1", false, false, true);
            assertTrue(xml.contains("<hex>436166C3A9202620"), xml);
            assertTrue(xml.contains("<name>Café &amp; &lt;Casa&gt;</name>"), xml);
            assertTrue(xml.contains("<authentication>WPA2PSK</authentication><encryption>AES</encryption>"), xml);
            assertTrue(xml.contains("<keyType>passPhrase</keyType>"), xml);
            assertTrue(xml.contains("<keyMaterial>clave&apos;segura&quot;1</keyMaterial>"), xml);
            assertTrue(xml.contains("<nonBroadcast>false</nonBroadcast>") && xml.contains("<connectionMode>auto</connectionMode>"), xml);
        }

        @Test
        @DisplayName("WPA3 usa SAE, 64 hexadecimales son clave de red y sin clave el perfil es abierto")
        void securityVariants() {
            assertTrue(Wifi.profileXml("Red", "frase-de-paso", true, true, false).contains("<authentication>WPA3SAE</authentication>"));
            assertTrue(Wifi.profileXml("Red", "a".repeat(64), false, false, true).contains("<keyType>networkKey</keyType>"));
            String open = Wifi.profileXml("Red", null, false, true, false);
            assertTrue(open.contains("<authentication>open</authentication><encryption>none</encryption>"), open);
            assertFalse(open.contains("sharedKey"), open);
            assertTrue(open.contains("<nonBroadcast>true</nonBroadcast>") && open.contains("<connectionMode>manual</connectionMode>"), open);
        }

        @Test
        @DisplayName("Leer un perfil devuelve SSID, seguridad y modo, y el XML expuesto nunca lleva la clave")
        void parsedProfileNeverCarriesTheKey() {
            String xml = Wifi.profileXml("Oficina <5G>", "secreto-123", false, false, true);
            WifiProfile profile = Wifi.profile("Oficina <5G>", 0, xml);
            assertEquals("Oficina <5G>", profile.ssid());
            assertEquals("WPA2PSK", profile.authentication());
            assertEquals("AES", profile.encryption());
            assertTrue(profile.autoConnect() && profile.allUsers() && !profile.groupPolicy());
            assertFalse(Wifi.profile("x", 2, xml).allUsers());
            assertTrue(Wifi.profile("x", 1, xml).groupPolicy());
            String redacted = Wifi.redact(xml);
            assertFalse(redacted.contains("secreto-123"), redacted);
            assertTrue(redacted.contains("<keyMaterial>[redactada]</keyMaterial>"), redacted);
        }

        @Test
        @DisplayName("Sin elemento name el SSID sale de su forma hexadecimal")
        void ssidFallsBackToHex() {
            String xml = "<WLANProfile><SSIDConfig><SSID><hex>4D69526564</hex></SSID></SSIDConfig></WLANProfile>";
            assertEquals("MiRed", Wifi.profile("MiRed", 0, xml).ssid());
        }
    }

    @Nested
    @DisplayName("Fila de red disponible")
    class Rows {
        @Test
        @DisplayName("Una fila WLAN_AVAILABLE_NETWORK se lee en sus desplazamientos")
        void availableNetworkRow() {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment row = arena.allocate(Wifi.NETWORK_SIZE, 8);
                String profile = "Casa";
                for (int i = 0; i < profile.length(); i++) row.set(JAVA_SHORT, i * 2L, (short) profile.charAt(i));
                byte[] ssid = "Casa-5G".getBytes(StandardCharsets.UTF_8);
                row.set(JAVA_INT, Wifi.OFF_N_SSID_LEN, ssid.length);
                MemorySegment.copy(ssid, 0, row, JAVA_BYTE, Wifi.OFF_N_SSID_LEN + 4, ssid.length);
                row.set(JAVA_INT, Wifi.OFF_N_BSSIDS, 3);
                row.set(JAVA_INT, Wifi.OFF_N_CONNECTABLE, 1);
                row.set(JAVA_INT, Wifi.OFF_N_SIGNAL, 87);
                row.set(JAVA_INT, Wifi.OFF_N_SECURED, 1);
                row.set(JAVA_INT, Wifi.OFF_N_AUTH, 9);
                row.set(JAVA_INT, Wifi.OFF_N_CIPHER, 4);
                row.set(JAVA_INT, Wifi.OFF_N_FLAGS, 3);
                WifiNetwork network = Wifi.network(row);
                assertEquals(new WifiNetwork("Casa-5G", 87, WifiNetwork.Security.WPA3_PERSONAL, "CCMP (AES)", true, true, "Casa", 3), network);
            }
        }

        @Test
        @DisplayName("SSID y perfil de un punto de acceso ajeno llegan sin bidi ni invisibles, con sus espacios intactos")
        void radioTextIsNeutralized() {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment row = arena.allocate(Wifi.NETWORK_SIZE, 8);
                String profile = "Red‮evil";
                for (int i = 0; i < profile.length(); i++) row.set(JAVA_SHORT, i * 2L, (short) profile.charAt(i));
                byte[] ssid = " Casa  2​ ".getBytes(StandardCharsets.UTF_8);
                row.set(JAVA_INT, Wifi.OFF_N_SSID_LEN, ssid.length);
                MemorySegment.copy(ssid, 0, row, JAVA_BYTE, Wifi.OFF_N_SSID_LEN + 4, ssid.length);
                WifiNetwork network = Wifi.network(row);
                assertEquals(" Casa  2 ", network.ssid(), "an SSID is an identifier: only control and format characters go");
                assertEquals("Redevil", network.profile());
                // UNA LONGITUD FALSA MAYOR QUE 32 NUNCA LEE FUERA DEL DOT11_SSID
                row.set(JAVA_INT, Wifi.OFF_N_SSID_LEN, 4_000);
                assertTrue(Wifi.ssidAt(row, Wifi.OFF_N_SSID_LEN).length() <= 32);
            }
        }

        @Test
        @DisplayName("La seguridad combina el algoritmo con el cifrado")
        void securityMapping() {
            assertEquals(WifiNetwork.Security.OPEN, WifiNetwork.security(1, false));
            assertEquals(WifiNetwork.Security.WEP, WifiNetwork.security(1, true));
            assertEquals(WifiNetwork.Security.WPA2_PERSONAL, WifiNetwork.security(7, true));
            assertEquals(WifiNetwork.Security.WPA2_ENTERPRISE, WifiNetwork.security(6, true));
            assertEquals(WifiNetwork.Security.WPA3_ENTERPRISE, WifiNetwork.security(11, true));
            assertEquals(WifiNetwork.Security.OWE, WifiNetwork.security(10, true));
            assertEquals(WifiNetwork.Security.OTHER, WifiNetwork.security(0x8000_0000, true));
        }
    }

    @Nested
    @DisplayName("Lectura en este equipo")
    class Live {
        @Test
        @DisplayName("Las interfaces coinciden con los adaptadores Wi-Fi de Windows y su asociación con su estado")
        void interfacesMatchWindows() throws IOException {
            assumeTrue(Wifi.controllable(), "wlanapi control unavailable");
            List<WifiInterface> interfaces;
            try {
                interfaces = Wifi.interfaces();
            } catch (Win32Exception e) {
                assumeTrue(false, "wlansvc unavailable: " + e.getMessage());
                return;
            }
            assumeTrue(!interfaces.isEmpty(), "no WLAN interface");
            String guids = TestShell.ps("Get-NetAdapter -IncludeHidden | Where-Object NdisPhysicalMedium -eq 9 | ForEach-Object { $_.InterfaceGuid }")
                    .toUpperCase(Locale.ROOT);
            for (WifiInterface wlan: interfaces) {
                assertTrue(guids.contains(wlan.guid()), wlan.guid() + " not in " + guids);
                Wifi.Association association = Wifi.association(wlan.guid());
                assertEquals(wlan.state() == WifiInterface.State.CONNECTED, association.state() == WifiInterface.State.CONNECTED);
            }
        }

        @Test
        @DisplayName("Cada perfil guardado aparece en netsh y las redes se leen sin escanear")
        void profilesMatchNetsh() throws IOException {
            assumeTrue(Wifi.controllable(), "wlanapi control unavailable");
            List<WifiInterface> interfaces;
            try {
                interfaces = Wifi.interfaces();
            } catch (Win32Exception e) {
                assumeTrue(false, "wlansvc unavailable: " + e.getMessage());
                return;
            }
            assumeTrue(!interfaces.isEmpty(), "no WLAN interface");
            String guid = interfaces.getFirst().guid();
            String netsh = TestShell.ps("netsh wlan show profiles");
            for (WifiProfile profile: Wifi.profiles(guid)) assertTrue(netsh.contains(profile.name()), profile.name());
            try {
                for (WifiNetwork network: Wifi.networks(guid, 0))
                    assertTrue(network.signal() >= 0 && network.signal() <= 100 && network.bssids() >= 0, network.toString());
            } catch (Win32Exception e) {
                // CON EL RADIO APAGADO wlansvc RECHAZA LA LISTA: ES UN ESTADO VALIDO DEL EQUIPO, NO UN FALLO DEL PUENTE
                assumeTrue(false, "network list unavailable: " + e.getMessage());
            }
        }

        @Test
        @DisplayName("wlansvc traduce un código de motivo a texto")
        void reasonCodesHaveText() {
            assumeTrue(Wifi.controllable(), "wlanapi control unavailable");
            // WLAN_REASON_CODE_UNKNOWN (0x10001)
            assertFalse(Wifi.reason(0x10001).isBlank());
            assertEquals("", Wifi.reason(0));
        }
    }
}
