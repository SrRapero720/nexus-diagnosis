package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.BluetoothPan;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Verifica la lectura del servicio NAP en registros SDP (UUID de 16, 32 y 128 bits, registros ajenos y mal formados), el
 * formato de las direcciones y, en este equipo, que cada dispositivo emparejado exista en la caché de BTHPORT.
 */
@DisplayName("Bluetooth PAN")
public class BluetoothTest {
    // REGISTRO NAP MINIMO: HANDLE, ServiceClassIDList = [0x1116] Y ProtocolDescriptorList = [L2CAP]
    private static final String NAP_RECORD = "351A" + "0900000A00010005" + "0900013503191116" + "0900043505350319" + "0100";

    @Nested
    @DisplayName("Registros SDP")
    class Sdp {
        @Test
        @DisplayName("Un registro con NAP en su lista de clases lo anuncia")
        void napUuid16() {
            assertTrue(Bluetooth.offersNap(hex(NAP_RECORD)));
        }

        @Test
        @DisplayName("La UUID de 32 y de 128 bits sobre la base de Bluetooth SIG también cuentan")
        void napLongForms() {
            assertTrue(Bluetooth.offersNap(hex("350C" + "090001" + "3505" + "1A00001116" + "0000")));
            assertTrue(Bluetooth.offersNap(hex("3518" + "090001" + "3511" + "1C" + "00001116" + "000010008000" + "00805F9B34FB" + "0000")));
            // MISMO VALOR CON OTRA BASE: NO ES LA UUID DE BLUETOOTH SIG
            assertFalse(Bluetooth.offersNap(hex("3518" + "090001" + "3511" + "1C" + "00001116" + "000010008000" + "00805F9B34FC" + "0000")));
        }

        @Test
        @DisplayName("0x1116 fuera de ServiceClassIDList no anuncia NAP")
        void napElsewhereIsIgnored() {
            // CLASES A2DP (0x110D) Y AVRCP (0x110E). 0x1116 SOLO APARECE COMO VALOR DE OTRO ATRIBUTO
            assertFalse(Bluetooth.offersNap(hex("3513" + "0900090A00001116" + "0900013506" + "19110D" + "19110E")));
        }

        @Test
        @DisplayName("Un registro truncado o con longitudes imposibles no anuncia nada ni falla")
        void malformedRecords() {
            assertFalse(Bluetooth.offersNap(new byte[0]));
            assertFalse(Bluetooth.offersNap(hex("35")));
            assertFalse(Bluetooth.offersNap(hex("37FFFFFFFF0900013503191116")));
            assertFalse(Bluetooth.offersNap(hex("3508090001350519")));
            assertFalse(Bluetooth.offersNap(hex("0900013503191116")));
        }
    }

    @Nested
    @DisplayName("Direcciones")
    class Addresses {
        @Test
        @DisplayName("La dirección se acepta con dos puntos, guiones o sin separador y vuelve con dos puntos")
        void addressRoundTrip() {
            assertEquals(0xA0B0BDF3226AL, Bluetooth.parse("A0:B0:BD:F3:22:6A"));
            assertEquals(0xA0B0BDF3226AL, Bluetooth.parse("a0-b0-bd-f3-22-6a"));
            assertEquals("A0:B0:BD:F3:22:6A", Bluetooth.address(Bluetooth.parse("a0b0bdf3226a")));
            assertThrows(IllegalArgumentException.class, () -> Bluetooth.parse("A0:B0:BD:F3:22"));
            assertThrows(IllegalArgumentException.class, () -> Bluetooth.parse(null));
        }
    }

    @Nested
    @DisplayName("Lectura en este equipo")
    class Live {
        @Test
        @DisplayName("Cada dispositivo emparejado tiene su clave en la caché de BTHPORT")
        void pairedDevicesAreInTheRegistry() throws IOException {
            assumeTrue(Bluetooth.available() && Bluetooth.radio(), "no Bluetooth radio");
            List<BluetoothPan.Device> devices = Bluetooth.devices();
            List<String> keys = Registry.keys(Registry.HKLM, "SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices");
            assertNotNull(keys);
            for (BluetoothPan.Device device: devices) {
                assertTrue(device.address().matches("([0-9A-F]{2}:){5}[0-9A-F]{2}"), device.address());
                assertTrue(keys.contains(device.address().replace(":", "").toLowerCase(Locale.ROOT)), device.address());
                assertTrue(!device.napEnabled() || device.napOffered(), device.toString());
            }
        }
    }

    private static byte[] hex(String text) {
        return HexFormat.of().parseHex(text);
    }
}
