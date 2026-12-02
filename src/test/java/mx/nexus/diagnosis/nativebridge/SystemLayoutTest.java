package mx.nexus.diagnosis.nativebridge;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemoryLayout;

import static java.lang.foreign.ValueLayout.*;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Verifica los tamaños y desplazamientos de las estructuras nativas de Wi-Fi, RAS, Bluetooth y WinINet: cada uno se deriva
 * aquí del orden de campos de la cabecera del SDK con el empaquetado de MSVC y se compara con la constante del puente y
 * con el sizeof que imprimió MSVC sobre el SDK 10.0.26100.
 */
@DisplayName("Disposición de estructuras de control del sistema")
public class SystemLayoutTest {
    private static final MemoryLayout DWORD = JAVA_INT, POINTER = ADDRESS, GUID = MemoryLayout.structLayout(JAVA_INT, JAVA_SHORT, JAVA_SHORT,
            MemoryLayout.sequenceLayout(8, JAVA_BYTE));

    @Nested
    @DisplayName("RAS (ras.h con pshpack4)")
    class RasLayout {
        @Test
        @DisplayName("RASENTRYNAMEW mide 1048 con dwFlags en 520 y la agenda en 524")
        void entryName() {
            long[] offsets = layout(4, DWORD, wide(257), DWORD, wide(261));
            assertArrayEquals(new long[]{0, Ras.OFF_EN_NAME, Ras.OFF_EN_FLAGS,
                    Ras.OFF_EN_PHONEBOOK, Ras.ENTRY_NAME_SIZE}, offsets);
            assertEquals(1048, offsets[4]);
        }

        @Test
        @DisplayName("RASENTRYW coloca los campos usados donde los deja MSVC")
        void entry() {
            // CAMPOS EN ORDEN DE rasapi.h: dwSize, dwfOptions, pais, area, telefono, 5 RASIPADDR, trama, protocolos, script, dispositivo,
            // X25, canales, 7 DWORD DE MULTIENLACE, dwType, dwEncryptionType, dwCustomAuthKey, guidId, szCustomDialDll,
            // dwVpnStrategy y dwfOptions2
            long[] offsets = layout(4, DWORD, DWORD, DWORD, DWORD, wide(11), wide(129), DWORD, DWORD, DWORD, DWORD, DWORD, DWORD,
                    DWORD, DWORD, DWORD, wide(260), wide(260), wide(260), wide(17), wide(129), wide(33), wide(201), wide(201), wide(201),
                    DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, GUID, wide(260), DWORD, DWORD);
            assertEquals(Ras.OFF_E_OPTIONS, offsets[1]);
            assertEquals(Ras.OFF_E_SERVER, offsets[5]);
            assertEquals(Ras.OFF_E_PROTOCOLS, offsets[13]);
            assertEquals(Ras.OFF_E_FRAMING, offsets[14]);
            assertEquals(Ras.OFF_E_DEVICE_TYPE, offsets[18]);
            assertEquals(Ras.OFF_E_DEVICE_NAME, offsets[19]);
            assertEquals(Ras.OFF_E_TYPE, offsets[34]);
            assertEquals(Ras.OFF_E_ENCRYPTION, offsets[35]);
            assertEquals(Ras.OFF_E_AUTH_KEY, offsets[36]);
            assertEquals(Ras.OFF_E_CUSTOM_DIAL, offsets[38]);
            assertEquals(3524, offsets[38], "offsetof(RASENTRYW, szCustomDialDll) printed by MSVC");
            assertEquals(Ras.OFF_E_STRATEGY, offsets[39]);
            assertEquals(Ras.OFF_E_OPTIONS2, offsets[40]);
            // EL sizeof COMPLETO DE WINVER 0x0A00 LO DIO MSVC. LOS CAMPOS USADOS QUEDAN DENTRO DEL TAMAÑO DE WINDOWS 7
            assertEquals(6724, Ras.ENTRY_SIZE);
            assertEquals(5616, Ras.MIN_ENTRY_SIZE);
        }

        @Test
        @DisplayName("RASDIALPARAMSW mide 2120 y alinea dwCallbackId a 4")
        void dialParams() {
            long[] offsets = layout(4, DWORD, wide(257), wide(129), wide(129), wide(257), wide(257), wide(16), DWORD, JAVA_LONG, DWORD, POINTER);
            assertEquals(Ras.OFF_D_NAME, offsets[1]);
            assertEquals(Ras.OFF_D_USER, offsets[4]);
            assertEquals(Ras.OFF_D_PASSWORD, offsets[5]);
            assertEquals(Ras.OFF_D_DOMAIN, offsets[6]);
            assertEquals(2100, offsets[8]);
            assertEquals(Ras.DIAL_SIZE, offsets[11]);
        }

        @Test
        @DisplayName("RASDIALEXTENSIONS mide 60 con dwfOptions en 4, como lo imprime MSVC para WINVER 0x0A00")
        void dialExtensions() {
            // dwSize, dwfOptions, hwndParent, reserved, reserved1, RASEAPINFO {dwSizeofEapInfo, pbEapInfo}, fSkipPppAuth,
            // RASDEVSPECIFICINFO {dwSize, pbDevSpecificInfo}
            long[] offsets = layout(4, DWORD, DWORD, POINTER, POINTER, POINTER, DWORD, POINTER, DWORD, DWORD, POINTER);
            assertEquals(Ras.OFF_X_OPTIONS, offsets[1]);
            assertEquals(Ras.EXTENSIONS_SIZE, offsets[10]);
            assertEquals(60, Ras.EXTENSIONS_SIZE);
        }

        @Test
        @DisplayName("RASCREDENTIALSW y RASDEVINFOW miden 1068 y 296")
        void credentialsAndDevices() {
            long[] credentials = layout(4, DWORD, DWORD, wide(257), wide(257), wide(16));
            assertArrayEquals(new long[]{0, Ras.OFF_CR_MASK, Ras.OFF_CR_USER,
                    Ras.OFF_CR_PASSWORD, Ras.OFF_CR_DOMAIN,
                    Ras.CREDENTIALS_SIZE}, credentials);
            assertArrayEquals(new long[]{0, Ras.OFF_DV_TYPE, Ras.OFF_DV_NAME,
                    Ras.DEVICE_SIZE}, layout(4, DWORD, wide(17), wide(129)));
        }
    }

    @Nested
    @DisplayName("Wi-Fi (wlanapi.h, alineación natural)")
    class WlanLayout {
        @Test
        @DisplayName("WLAN_AVAILABLE_NETWORK mide 628 con la señal en 604")
        void availableNetwork() {
            MemoryLayout ssid = MemoryLayout.structLayout(JAVA_INT, MemoryLayout.sequenceLayout(32, JAVA_BYTE));
            long[] offsets = layout(8, wide(256), ssid, DWORD, DWORD, DWORD, DWORD, DWORD, MemoryLayout.sequenceLayout(8, JAVA_INT), DWORD,
                    DWORD, DWORD, DWORD, DWORD, DWORD, DWORD);
            assertEquals(Wifi.OFF_N_SSID_LEN, offsets[1]);
            assertEquals(Wifi.OFF_N_BSSIDS, offsets[3]);
            assertEquals(Wifi.OFF_N_CONNECTABLE, offsets[4]);
            assertEquals(Wifi.OFF_N_SIGNAL, offsets[9]);
            assertEquals(Wifi.OFF_N_SECURED, offsets[10]);
            assertEquals(Wifi.OFF_N_AUTH, offsets[11]);
            assertEquals(Wifi.OFF_N_CIPHER, offsets[12]);
            assertEquals(Wifi.OFF_N_FLAGS, offsets[13]);
            assertEquals(Wifi.NETWORK_SIZE, offsets[15]);
        }

        @Test
        @DisplayName("WLAN_CONNECTION_PARAMETERS y WLAN_PROFILE_INFO miden 40 y 516")
        void connectionAndProfile() {
            long[] parameters = layout(8, DWORD, POINTER, POINTER, POINTER, DWORD, DWORD);
            assertEquals(Wifi.OFF_CP_PROFILE, parameters[1]);
            assertEquals(Wifi.OFF_CP_BSS_TYPE, parameters[4]);
            assertEquals(Wifi.PARAMS_SIZE, parameters[6]);
            assertArrayEquals(new long[]{0, Wifi.OFF_P_FLAGS, Wifi.PROFILE_SIZE}, layout(8, wide(256), DWORD));
        }
    }

    @Nested
    @DisplayName("Bluetooth y WinINet")
    class OtherLayout {
        @Test
        @DisplayName("BLUETOOTH_DEVICE_INFO mide 560 y los parámetros de búsqueda 40")
        void bluetooth() {
            long[] info = layout(8, DWORD, JAVA_LONG, DWORD, DWORD, DWORD, DWORD, MemoryLayout.sequenceLayout(8, JAVA_SHORT),
                    MemoryLayout.sequenceLayout(8, JAVA_SHORT), wide(248));
            assertEquals(Bluetooth.OFF_DI_ADDRESS, info[1]);
            assertEquals(Bluetooth.OFF_DI_CONNECTED, info[3]);
            assertEquals(Bluetooth.OFF_DI_REMEMBERED, info[4]);
            assertEquals(Bluetooth.OFF_DI_AUTHENTICATED, info[5]);
            assertEquals(Bluetooth.OFF_DI_NAME, info[8]);
            assertEquals(Bluetooth.DEVICE_INFO_SIZE, info[9]);
            long[] search = layout(8, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, JAVA_BYTE, POINTER);
            assertEquals(Bluetooth.OFF_S_AUTHENTICATED, search[1]);
            assertEquals(Bluetooth.OFF_S_REMEMBERED, search[2]);
            assertEquals(Bluetooth.OFF_S_CONNECTED, search[4]);
            assertEquals(32, search[7]);
            assertEquals(Bluetooth.SEARCH_SIZE, search[8]);
        }

        @Test
        @DisplayName("INTERNET_PER_CONN_OPTION_LISTW mide 32 y cada opción 16")
        void wininet() {
            long[] list = layout(8, DWORD, POINTER, DWORD, DWORD, POINTER);
            assertArrayEquals(new long[]{0, WinInet.OFF_L_CONNECTION, WinInet.OFF_L_COUNT, WinInet.OFF_L_ERROR, WinInet.OFF_L_OPTIONS,
                    WinInet.LIST_SIZE}, list);
            // LA UNION DWORD/LPWSTR/FILETIME TOMA EL ANCHO Y LA ALINEACION DEL PUNTERO
            assertArrayEquals(new long[]{0, WinInet.OFF_O_VALUE, WinInet.OPTION_SIZE}, layout(8, DWORD, POINTER));
        }
    }

    // DESPLAZAMIENTO DE CADA CAMPO EN ORDEN DE DECLARACION Y, AL FINAL, EL sizeof: CADA CAMPO SE ALINEA A
    // MIN(SU ALINEACION, pack) Y EL TOTAL AL MAYOR DE ELLOS, COMO HACE MSVC CON #pragma pack
    static long[] layout(int pack, MemoryLayout... fields) {
        long[] offsets = new long[fields.length + 1];
        long offset = 0, widest = 1;
        for (int i = 0; i < fields.length; i++) {
            long align = Math.min(fields[i].byteAlignment(), pack);
            offset = (offset + align - 1) / align * align;
            offsets[i] = offset;
            offset += fields[i].byteSize();
            widest = Math.max(widest, align);
        }
        offsets[fields.length] = (offset + widest - 1) / widest * widest;
        return offsets;
    }

    private static MemoryLayout wide(int chars) {
        return MemoryLayout.sequenceLayout(chars, JAVA_CHAR);
    }
}
