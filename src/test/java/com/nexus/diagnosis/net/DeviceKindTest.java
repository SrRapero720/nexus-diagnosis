package com.nexus.diagnosis.net;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Pruebas de la heuristica de clasificacion: un fabricante multi-categoria no asigna tipo por si solo,
 * el hostname manda, y los fabricantes de una sola categoria si clasifican. Cubre el fallo Samsung=TV.
 */
class DeviceKindTest {

    @Test
    void multiCategoryVendorAloneStaysGeneric() {
        // FALLO REAL: UN Galaxy A12 (SAMSUNG, SIN HOSTNAME) NO DEBE SALIR COMO SMART TV
        assertEquals(DeviceKind.GENERIC, DeviceKind.classify("Samsung Electronics", null, false));
        assertEquals(DeviceKind.GENERIC, DeviceKind.classify("Apple, Inc.", null, false));
        assertEquals(DeviceKind.GENERIC, DeviceKind.classify("Xiaomi Communications", "", false));
    }

    @Test
    void hostnameHintsClassify() {
        assertEquals(DeviceKind.PHONE, DeviceKind.classify("Samsung Electronics", "Galaxy-A12", false));
        assertEquals(DeviceKind.PHONE, DeviceKind.classify("Samsung Electronics", "SM-A125F", false));
        assertEquals(DeviceKind.WATCH, DeviceKind.classify("Samsung Electronics", "SM-R910", false));
        assertEquals(DeviceKind.TV, DeviceKind.classify("Samsung Electronics", "Samsung-Smart-TV", false));
        assertEquals(DeviceKind.LAPTOP, DeviceKind.classify(null, "MacBook-Pro", false));
    }

    @Test
    void singleCategoryVendorClassifies() {
        assertEquals(DeviceKind.PRINTER, DeviceKind.classify("Brother Industries", null, false));
        assertEquals(DeviceKind.CAMERA, DeviceKind.classify("Hikvision Digital Technology", null, false));
        assertEquals(DeviceKind.NAS, DeviceKind.classify("Synology", null, false));
        assertEquals(DeviceKind.IOT, DeviceKind.classify("Espressif Inc.", null, false));
    }

    @Test
    void routerFlagWins() {
        assertEquals(DeviceKind.ROUTER, DeviceKind.classify("Samsung Electronics", "Galaxy-A12", true));
    }

    @Test
    void adbEvidenceOnlyFallsBackToAndroidWhenTheModelDoesNotIdentifyTheFormFactor() {
        assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Samsung Electronics", "SM-X unknown", false, true));
        assertEquals(DeviceKind.PHONE, DeviceKind.classify("Samsung Electronics", "Pixel 8", false, true));
        assertEquals(DeviceKind.TV, DeviceKind.classify("Samsung Electronics", "BRAVIA Android TV", false, true));
        assertEquals(DeviceKind.TV, DeviceKind.classify(null, "android-tv", false, true));
        assertEquals(DeviceKind.TV, DeviceKind.classify(null, "Android TV", false, true));
        assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Espressif Inc", "unknown", false, true));
    }
}
