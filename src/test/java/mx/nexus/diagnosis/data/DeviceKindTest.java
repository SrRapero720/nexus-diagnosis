package mx.nexus.diagnosis.data;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

// VERIFICA LA CLASIFICACIÓN: PRIORIZA EL NOMBRE DEL HOST, LUEGO LA EVIDENCIA DE MÓVIL Y SOLO INFIERE POR FABRICANTES DE UNA CATEGORÍA.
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
        assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Samsung Electronics", "Galaxy-A12", false));
        assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Samsung Electronics", "SM-A125F", false));
        assertEquals(DeviceKind.IPHONE, DeviceKind.classify(null, "iPhone-de-Ana.local", false));
        assertEquals(DeviceKind.IPHONE, DeviceKind.classify("Apple, Inc.", "iPad", false));
        assertEquals(DeviceKind.PHONE, DeviceKind.classify(null, "phone-invitado", false));
        assertEquals(DeviceKind.WATCH, DeviceKind.classify("Samsung Electronics", "SM-R910", false));
        assertEquals(DeviceKind.TV, DeviceKind.classify("Samsung Electronics", "Samsung-Smart-TV", false));
        assertEquals(DeviceKind.LAPTOP, DeviceKind.classify(null, "MacBook-Pro", false));
        assertEquals(DeviceKind.LAPTOP, DeviceKind.classify(null, "Pixelbook", false), "a Pixelbook is a laptop, never an Android phone");
        assertEquals(DeviceKind.TV, DeviceKind.classify(null, "android-tv", false));
    }

    @Test
    void accessPointsAndMeshUnitsAreTheirOwnKind() {
        // CASO REAL: LOS EAP DE TP-LINK OMADA ANUNCIAN omadaeap.net EN SU CERTIFICADO
        assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("", "omadaeap.net", false));
        assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("TP-LINK", "EAP225-Piso2", false));
        assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("Ubiquiti", "UAP-AC-Lite", false));
        assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("Ubiquiti", "U6-Pro", false));
        assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("Netgear", "Orbi-Satellite", false));
        assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("Ruckus Wireless", null, false));
        assertEquals(DeviceKind.ROUTER, DeviceKind.classify("Ubiquiti", "", false), "a multi-category vendor keeps its single rule");
        assertEquals(DeviceKind.ROUTER, DeviceKind.classify("TP-LINK", "EAP225-Piso2", true), "the gateway flag still wins");
        assertEquals("Punto de acceso", DeviceKind.ACCESS_POINT.label());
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
    void mobileEvidenceClassifiesByPlatformAndForm() {
        HostEvidence adb = HostEvidence.NONE.withMobile(true, false, false, false, false, HostEvidence.Form.UNKNOWN, "SM-X unknown", "");
        assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Samsung Electronics", "SM-X unknown", false, adb, ServiceInfo.NONE));
        assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Samsung Electronics", "Pixel 8", false, adb, ServiceInfo.NONE));
        assertEquals(DeviceKind.TV, DeviceKind.classify("Samsung Electronics", "BRAVIA Android TV", false, adb, ServiceInfo.NONE));
        assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Espressif Inc", "unknown", false, adb, ServiceInfo.NONE));
        // QUICK SHARE DECLARA EL FORMATO: UN PORTATIL CON QUICK SHARE DE WINDOWS NO ES ANDROID
        HostEvidence phone = HostEvidence.NONE.withMobile(false, false, false, true, false, HostEvidence.Form.PHONE, "", "Pixel de Ana");
        HostEvidence laptop = HostEvidence.NONE.withMobile(false, false, false, true, false, HostEvidence.Form.LAPTOP, "", "DESKTOP-J");
        assertEquals(DeviceKind.ANDROID, DeviceKind.classify("", "", false, phone, ServiceInfo.NONE));
        assertEquals(DeviceKind.LAPTOP, DeviceKind.classify("", "", false, laptop, ServiceInfo.NONE));
        assertTrue(phone.android());
        assertTrue(laptop.mobile());
        assertEquals(false, laptop.android());
        // CONTINUITY SIN MODELO ES UN IPHONE O IPAD; CON MODELO DE device-info ES UN MAC
        HostEvidence apple = HostEvidence.NONE.withMobile(false, false, false, false, true, HostEvidence.Form.UNKNOWN, "", "iPhone de Ana");
        HostEvidence mac = HostEvidence.NONE.withMobile(false, false, false, false, true, HostEvidence.Form.LAPTOP, "MacBookPro18,3", "MacBook de Ana");
        HostEvidence unknownMac = HostEvidence.NONE.withMobile(false, false, false, false, true, HostEvidence.Form.UNKNOWN, "Mac14,2", "Mac de Ana");
        assertEquals(DeviceKind.IPHONE, DeviceKind.classify("", "", false, apple, ServiceInfo.NONE));
        assertEquals(DeviceKind.LAPTOP, DeviceKind.classify("", mac.model(), false, mac, ServiceInfo.NONE));
        assertEquals(DeviceKind.LAPTOP, DeviceKind.classify("", unknownMac.model(), false, unknownMac, ServiceInfo.NONE));
        assertEquals(DeviceKind.PRINTER, DeviceKind.classify("", "", false, apple, new ServiceInfo("", "", "HP M110w", "HP", true, List.of(), "IPP")));
    }

    @Test
    void evidenceLabelsNameThePlatformAndItsSources() {
        HostEvidence both = HostEvidence.NONE.withMobile(true, false, false, true, false, HostEvidence.Form.PHONE, "Pixel 8", "");
        assertEquals("Android probable por ADB + Quick Share (mDNS) · Pixel 8", both.label());
        HostEvidence apple = HostEvidence.NONE.withIpv6(HostEvidence.Ipv6Source.OBSERVED)
                .withMobile(false, false, false, false, true, HostEvidence.Form.UNKNOWN, "", "iPhone de Ana");
        assertEquals("IPv6 vía NDP · Apple probable por Continuity (mDNS)", apple.label());
        // UN ANUNCIO QUE DEJA DE VERSE SOBREVIVE DOS RONDAS Y SE OLVIDA A LA TERCERA
        HostEvidence faded = both.merge(HostEvidence.NONE).merge(HostEvidence.NONE);
        assertTrue(faded.mobile());
        assertEquals(false, faded.merge(HostEvidence.NONE).mobile());
        assertTrue(DeviceKind.ANDROID.mobile());
        assertEquals(false, DeviceKind.LAPTOP.mobile());
    }
}
