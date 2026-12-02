package mx.nexus.diagnosis.data;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.text.Normalizer;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica la clasificación por puntaje: protocolos que identifican, nombres por token, plataforma móvil y fabricante. */
@DisplayName("Tipo de dispositivo")
public class DeviceKindTest {

    private static HostEvidence signals(HostEvidence.Signal... signals) {
        return HostEvidence.NONE.withSignals(Set.of(signals));
    }

    private static ServiceInfo probed(HostEvidence.Signal... signals) {
        return new ServiceInfo("", "", "", "", false, List.of(), "TCP", EnumSet.copyOf(List.of(signals)));
    }

    @Nested
    @DisplayName("Nombres y fabricantes")
    class Names {
        @Test
        @DisplayName("Un fabricante multicategoría sin otra pista queda genérico")
        void multiCategoryVendorAloneStaysGeneric() {
            // FALLO REAL: UN Galaxy A12 (SAMSUNG, SIN HOSTNAME) NO DEBE SALIR COMO SMART TV
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify("Samsung Electronics", null, false));
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify("Apple, Inc.", null, false));
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify("Xiaomi Communications", "", false));
        }

        @Test
        @DisplayName("Las pistas del nombre clasifican teléfonos, tabletas, relojes, TV y portátiles")
        void hostnameHintsClassify() {
            assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Samsung Electronics", "Galaxy-A12", false));
            assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Samsung Electronics", "SM-A125F", false));
            assertEquals(DeviceKind.IPHONE, DeviceKind.classify(null, "iPhone-de-Ana.local", false));
            assertEquals(DeviceKind.TABLET, DeviceKind.classify("Apple, Inc.", "iPad", false));
            assertEquals(DeviceKind.TABLET, DeviceKind.classify("Samsung Electronics", "Galaxy-Tab-S8", false));
            assertEquals(DeviceKind.TABLET, DeviceKind.classify("Samsung Electronics", "SM-X700", false));
            assertEquals(DeviceKind.PHONE, DeviceKind.classify(null, "phone-invitado", false));
            assertEquals(DeviceKind.WATCH, DeviceKind.classify("Samsung Electronics", "SM-R910", false));
            assertEquals(DeviceKind.WATCH, DeviceKind.classify(null, "Galaxy-Watch5", false));
            assertEquals(DeviceKind.TV, DeviceKind.classify("Samsung Electronics", "Samsung-Smart-TV", false));
            assertEquals(DeviceKind.TV, DeviceKind.classify(null, "android-tv", false));
            assertEquals(DeviceKind.STREAMER, DeviceKind.classify(null, "Apple-TV", false));
            assertEquals(DeviceKind.STREAMER, DeviceKind.classify(null, "Chromecast", false));
            assertEquals(DeviceKind.STREAMER, DeviceKind.classify(null, "SHIELD-TV", false), "a Shield is a streamer, not a TV");
            assertEquals(DeviceKind.TV, DeviceKind.classify(null, "TCL Roku TV", false), "the longer phrase wins");
            assertEquals(DeviceKind.LAPTOP, DeviceKind.classify(null, "MacBook-Pro", false));
            assertEquals(DeviceKind.LAPTOP, DeviceKind.classify(null, "Pixelbook", false), "a Pixelbook is a laptop, never an Android phone");
            assertEquals(DeviceKind.DESKTOP, DeviceKind.classify(null, "DESKTOP-4F2K9", false));
            assertEquals(DeviceKind.COMPUTER, DeviceKind.classify(null, "Jorge-PC", false));
        }

        @Test
        @DisplayName("Los tokens evitan los falsos positivos por subcadena")
        void tokensAvoidSubstringFalsePositives() {
            assertEquals(DeviceKind.COMPUTER, DeviceKind.classify(null, "Contacto-PC", false), "ont inside a word is not an ONT");
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify(null, "front-desk", false));
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify(null, "leap-server", false), "eap inside leap is not an access point");
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify(null, "decoder", false));
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify(null, "core-switch", false), "a network switch is not a console");
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify(null, "blueprint", false));
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify(null, "nashville", false));
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify(null, "echo-server", false));
            assertEquals(DeviceKind.ROUTER, DeviceKind.classify(null, "ont-huawei", false));
            assertEquals(DeviceKind.NAS, DeviceKind.classify(null, "nas-casa", false));
        }

        @Test
        @DisplayName("Los acentos se ignoran sin Normalizer, también en texto ya descompuesto")
        void accentsAreFolded() {
            assertEquals(DeviceKind.CAMERA, DeviceKind.classify(null, "Cámara-Patio", false));
            assertEquals(DeviceKind.SCANNER, DeviceKind.classify(null, "Escáner-Oficina", false));
            assertEquals(DeviceKind.PHONE, DeviceKind.classify(null, "Móvil de Inés", false));
            assertEquals(DeviceKind.LAPTOP, DeviceKind.classify(null, "Portátil-Joaquín", false));
            assertEquals(DeviceKind.CAMERA, DeviceKind.classify(null, "Cámara-Patio", false), "a combining accent stays in its token");
            assertEquals(List.of("televisor", "sala", "ninos"), DeviceKind.tokens("TELEVISOR Sala-Niños"));
            assertEquals(List.of("zlutoucky", "kun"), DeviceKind.tokens("Žluťoučký kůň"), "Latin Extended-A folds like NFD");
        }

        @Test
        @DisplayName("La tabla de acentos da la misma letra base que NFD en Latin-1 y Latin Extendido-A")
        void foldMatchesNfd() {
            for (char c = 0xC0; c < 0x180; c++) {
                if (!Character.isLowerCase(c)) continue;
                // LA PRUEBA CORRE EN LA JVM, DONDE NFD SI TIENE SU TABLA: ES LA REFERENCIA DE LA TABLA PROPIA
                final String decomposed = Normalizer.normalize(String.valueOf(c), Normalizer.Form.NFD).replaceAll("\\p{M}", "");
                final char expected = decomposed.length() == 1 && decomposed.charAt(0) >= 'a' && decomposed.charAt(0) <= 'z' ? decomposed.charAt(0) : '?';
                final char folded = DeviceKind.fold(c), actual = folded >= 'a' && folded <= 'z' ? folded : '?';
                assertEquals(expected, actual, "U+" + Integer.toHexString(c));
            }
        }

        @Test
        @DisplayName("Los nombres de fábrica de impresoras se reconocen sin OUI")
        void factoryPrinterHostnames() {
            assertEquals(DeviceKind.PRINTER, DeviceKind.classify(null, "NPI3C2AF4", false));
            assertEquals(DeviceKind.PRINTER, DeviceKind.classify(null, "BRW0080927AFBCE", false));
            assertEquals(DeviceKind.PRINTER, DeviceKind.classify(null, "EPSON1A2B3C", false));
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify(null, "NPI3C2AF", false), "the MAC suffix length must match");
        }

        @Test
        @DisplayName("Los puntos de acceso y las mallas son su propio tipo")
        void accessPointsAndMeshUnitsAreTheirOwnKind() {
            // CASO REAL: LOS EAP DE TP-LINK OMADA ANUNCIAN omadaeap.net EN SU CERTIFICADO
            assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("", "omadaeap.net", false));
            assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("TP-LINK", "EAP225-Piso2", false));
            assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("Ubiquiti", "UAP-AC-Lite", false));
            assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("Ubiquiti", "U6-Pro", false));
            assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("Netgear", "Orbi-Satellite", false));
            assertEquals(DeviceKind.ACCESS_POINT, DeviceKind.classify("Ruckus Wireless", null, false));
            assertEquals(DeviceKind.ROUTER, DeviceKind.classify("Ubiquiti", "", false), "a single-category vendor still classifies");
            assertEquals(DeviceKind.ROUTER, DeviceKind.classify("TP-LINK", "EAP225-Piso2", true), "the gateway flag still wins");
            assertEquals("Punto de acceso", DeviceKind.ACCESS_POINT.label());
        }

        @Test
        @DisplayName("Un fabricante de una sola categoría clasifica")
        void singleCategoryVendorClassifies() {
            assertEquals(DeviceKind.PRINTER, DeviceKind.classify("Brother Industries", null, false));
            assertEquals(DeviceKind.CAMERA, DeviceKind.classify("Hikvision Digital Technology", null, false));
            assertEquals(DeviceKind.NAS, DeviceKind.classify("Synology", null, false));
            assertEquals(DeviceKind.IOT, DeviceKind.classify("Espressif Inc.", null, false));
            assertEquals(DeviceKind.STREAMER, DeviceKind.classify("Roku, Inc", null, false));
        }

        @Test
        @DisplayName("La puerta de enlace siempre es router")
        void routerFlagWins() {
            assertEquals(DeviceKind.ROUTER, DeviceKind.classify("Samsung Electronics", "Galaxy-A12", true));
            assertEquals(DeviceKind.ROUTER, DeviceKind.classify("", "", true, HostEvidence.NONE, probed(HostEvidence.Signal.IPP)));
        }
    }

    @Nested
    @DisplayName("Protocolos")
    class Protocols {
        @Test
        @DisplayName("El modelo Apple decide el tipo de cada equipo Apple")
        void appleModelIdentifiers() {
            assertEquals(DeviceKind.IPHONE, DeviceKind.apple("iPhone15,2"));
            assertEquals(DeviceKind.TABLET, DeviceKind.apple("iPad13,1"));
            assertEquals(DeviceKind.STREAMER, DeviceKind.apple("AppleTV6,2"));
            assertEquals(DeviceKind.SPEAKER, DeviceKind.apple("AudioAccessory5,1"));
            assertEquals(DeviceKind.LAPTOP, DeviceKind.apple("MacBookPro18,3"));
            assertEquals(DeviceKind.DESKTOP, DeviceKind.apple("Macmini9,1"));
            assertEquals(DeviceKind.DESKTOP, DeviceKind.apple("iMac21,1"));
            assertEquals(DeviceKind.COMPUTER, DeviceKind.apple("Mac14,2"));
            assertEquals(DeviceKind.WATCH, DeviceKind.apple("Watch6,1"));
            assertNull(DeviceKind.apple("MacBook de Ana"));
            assertNull(DeviceKind.apple("Xserve"));
            HostEvidence appleTv = HostEvidence.NONE.withMobile(false, false, false, false, true, HostEvidence.Form.UNKNOWN,
                    "AppleTV6,2", "Sala").withSignals(Set.of(HostEvidence.Signal.AIRPLAY));
            assertEquals(DeviceKind.STREAMER, DeviceKind.classify("Apple, Inc.", "", false, appleTv, ServiceInfo.NONE),
                    "Continuity alone would say iPhone, the model says Apple TV");
        }

        @Test
        @DisplayName("Un protocolo que identifica al equipo gana a su nombre")
        void strongProtocolsBeatNames() {
            ServiceInfo printer = new ServiceInfo("", "", "HP M110w", "HP", true, List.of(), "IPP");
            assertEquals(DeviceKind.PRINTER, DeviceKind.classify("", "laptop-oficina", false, HostEvidence.NONE, printer));
            assertEquals(DeviceKind.ROUTER, DeviceKind.classify("", "my-pc", false, signals(HostEvidence.Signal.UPNP_GATEWAY), ServiceInfo.NONE));
            assertEquals(DeviceKind.SPEAKER, DeviceKind.classify("", "", false,
                    signals(HostEvidence.Signal.SONOS, HostEvidence.Signal.AIRPLAY, HostEvidence.Signal.MEDIA_RENDERER), ServiceInfo.NONE));
            assertEquals(DeviceKind.TV, DeviceKind.classify("", "", false, signals(HostEvidence.Signal.TV_REMOTE), ServiceInfo.NONE));
            assertEquals(DeviceKind.CAMERA, DeviceKind.classify("", "", false, signals(HostEvidence.Signal.HOMEKIT_CAMERA,
                    HostEvidence.Signal.HOMEKIT), ServiceInfo.NONE));
        }

        @Test
        @DisplayName("Un multifuncional es impresora y solo el escaneo sin impresión es escáner")
        void scannerOnlyWithoutPrinting() {
            assertEquals(DeviceKind.SCANNER, DeviceKind.classify("", "", false, signals(HostEvidence.Signal.ESCL), ServiceInfo.NONE));
            assertEquals(DeviceKind.PRINTER, DeviceKind.classify("", "", false,
                    signals(HostEvidence.Signal.ESCL, HostEvidence.Signal.IPP), ServiceInfo.NONE));
            assertEquals(DeviceKind.PRINTER, DeviceKind.classify("", "", false, HostEvidence.NONE,
                    probed(HostEvidence.Signal.RAW, HostEvidence.Signal.ESCL)));
        }

        @Test
        @DisplayName("Los protocolos ambiguos ceden ante un nombre y deciden sin él")
        void ambiguousProtocolsAndNames() {
            HostEvidence cast = HostEvidence.NONE.withMobile(false, false, false, false, false, HostEvidence.Form.UNKNOWN,
                    "Google Nest Mini", "Cocina").withSignals(Set.of(HostEvidence.Signal.CAST));
            assertEquals(DeviceKind.SPEAKER, DeviceKind.classify("Google, Inc.", "", false, cast, ServiceInfo.NONE));
            assertEquals(DeviceKind.STREAMER, DeviceKind.classify("Google, Inc.", "", false, signals(HostEvidence.Signal.CAST), ServiceInfo.NONE));
            assertEquals(DeviceKind.TV, DeviceKind.classify("LG Electronics", "", false, signals(HostEvidence.Signal.AIRPLAY), ServiceInfo.NONE));
            assertEquals(DeviceKind.STREAMER, DeviceKind.classify("Apple, Inc.", "", false, signals(HostEvidence.Signal.AIRPLAY), ServiceInfo.NONE),
                    "an Apple AirPlay receiver without a model is an Apple TV");
            assertEquals(DeviceKind.TV, DeviceKind.classify("", "BRAVIA-4K", false, signals(HostEvidence.Signal.CAST,
                    HostEvidence.Signal.ANDROID_TV), ServiceInfo.NONE));
            assertEquals(DeviceKind.STREAMER, DeviceKind.classify("", "", false, HostEvidence.NONE, probed(HostEvidence.Signal.ROKU)));
            assertEquals(DeviceKind.IPHONE, DeviceKind.classify("", "", false, HostEvidence.NONE, probed(HostEvidence.Signal.IOS)));
        }

        @Test
        @DisplayName("SMB, NetBIOS y RDP señalan una computadora")
        void computerSignals() {
            assertEquals(DeviceKind.COMPUTER, DeviceKind.classify("", "", false, HostEvidence.NONE,
                    probed(HostEvidence.Signal.SMB, HostEvidence.Signal.NETBIOS)));
            assertEquals(DeviceKind.COMPUTER, DeviceKind.classify("", "", false, HostEvidence.NONE, probed(HostEvidence.Signal.RDP)));
            assertEquals(DeviceKind.NAS, DeviceKind.classify("Synology Incorporated", "DiskStation", false, HostEvidence.NONE,
                    probed(HostEvidence.Signal.SMB, HostEvidence.Signal.NETBIOS)));
            assertEquals(DeviceKind.GENERIC, DeviceKind.classify("", "", false, signals(HostEvidence.Signal.HTTP), ServiceInfo.NONE),
                    "a web server alone says nothing about the device");
        }
    }

    @Nested
    @DisplayName("Evidencia móvil")
    class Mobile {
        @Test
        @DisplayName("La evidencia móvil clasifica por plataforma y formato")
        void mobileEvidenceClassifiesByPlatformAndForm() {
            HostEvidence adb = HostEvidence.NONE.withMobile(true, false, false, false, false, HostEvidence.Form.UNKNOWN, "SM-X unknown", "");
            assertEquals(DeviceKind.TABLET, DeviceKind.classify("Samsung Electronics", "", false, adb, ServiceInfo.NONE),
                    "the announced Galaxy Tab model decides the form");
            HostEvidence bare = HostEvidence.NONE.withMobile(true, false, false, false, false, HostEvidence.Form.UNKNOWN, "", "");
            assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Samsung Electronics", "Pixel 8", false, bare, ServiceInfo.NONE));
            assertEquals(DeviceKind.TV, DeviceKind.classify("Samsung Electronics", "BRAVIA Android TV", false, bare, ServiceInfo.NONE));
            assertEquals(DeviceKind.ANDROID, DeviceKind.classify("Espressif Inc", "unknown", false, bare, ServiceInfo.NONE));
            // QUICK SHARE DECLARA EL FORMATO: UN PORTATIL CON QUICK SHARE DE WINDOWS NO ES ANDROID
            HostEvidence phone = HostEvidence.NONE.withMobile(false, false, false, true, false, HostEvidence.Form.PHONE, "", "Pixel de Ana");
            HostEvidence tablet = HostEvidence.NONE.withMobile(false, false, false, true, false, HostEvidence.Form.TABLET, "", "Tab de Ana");
            HostEvidence laptop = HostEvidence.NONE.withMobile(false, false, false, true, false, HostEvidence.Form.LAPTOP, "", "DESKTOP-J");
            assertEquals(DeviceKind.ANDROID, DeviceKind.classify("", "", false, phone, ServiceInfo.NONE));
            assertEquals(DeviceKind.TABLET, DeviceKind.classify("", "", false, tablet, ServiceInfo.NONE));
            assertEquals(DeviceKind.COMPUTER, DeviceKind.classify("", "", false, laptop.withMobile(false, false, false, true, false,
                    HostEvidence.Form.LAPTOP, "", ""), ServiceInfo.NONE));
            assertEquals(DeviceKind.DESKTOP, DeviceKind.classify("", "", false, laptop, ServiceInfo.NONE), "the announced name decides a tie");
            assertTrue(phone.android());
            assertTrue(laptop.mobile());
            assertFalse(laptop.android());
            // CONTINUITY SIN MODELO ES UN IPHONE. CON MODELO MAC ES UNA COMPUTADORA APPLE
            HostEvidence apple = HostEvidence.NONE.withMobile(false, false, false, false, true, HostEvidence.Form.UNKNOWN, "", "iPhone de Ana");
            HostEvidence mac = HostEvidence.NONE.withMobile(false, false, false, false, true, HostEvidence.Form.LAPTOP, "MacBookPro18,3", "MacBook de Ana");
            HostEvidence unknownMac = HostEvidence.NONE.withMobile(false, false, false, false, true, HostEvidence.Form.UNKNOWN, "Mac14,2", "Mac de Ana");
            assertEquals(DeviceKind.IPHONE, DeviceKind.classify("", "", false, apple, ServiceInfo.NONE));
            assertEquals(DeviceKind.LAPTOP, DeviceKind.classify("", mac.model(), false, mac, ServiceInfo.NONE));
            assertEquals(DeviceKind.COMPUTER, DeviceKind.classify("", unknownMac.model(), false, unknownMac, ServiceInfo.NONE));
            assertEquals(DeviceKind.PRINTER, DeviceKind.classify("", "", false, apple, new ServiceInfo("", "", "HP M110w", "HP", true, List.of(), "IPP")));
        }

        @Test
        @DisplayName("La etiqueta nombra la plataforma, sus fuentes y los servicios")
        void evidenceLabelsNameThePlatformAndItsSources() {
            HostEvidence both = HostEvidence.NONE.withMobile(true, false, false, true, false, HostEvidence.Form.PHONE, "Pixel 8", "");
            assertEquals("Android probable por ADB + Quick Share (mDNS) · Pixel 8", both.label());
            HostEvidence apple = HostEvidence.NONE.withIpv6(HostEvidence.Ipv6Source.OBSERVED)
                    .withMobile(false, false, false, false, true, HostEvidence.Form.UNKNOWN, "", "iPhone de Ana");
            assertEquals("IPv6 vía NDP · Apple probable por Continuity (mDNS)", apple.label());
            HostEvidence cast = signals(HostEvidence.Signal.CAST, HostEvidence.Signal.SPOTIFY).withServices(probed(HostEvidence.Signal.SMB));
            assertEquals("Servicios: Google Cast + Spotify Connect + SMB", cast.label());
            assertEquals(List.of("Google Cast", "Spotify Connect", "SMB"), cast.sources());
            assertEquals("Tipo elegido por el usuario · Servicios: Google Cast + Spotify Connect + SMB", cast.withChosen().label());
            // UN ANUNCIO QUE DEJA DE VERSE SOBREVIVE DOS RONDAS Y SE OLVIDA A LA TERCERA
            HostEvidence faded = both.merge(HostEvidence.NONE).merge(HostEvidence.NONE);
            assertTrue(faded.mobile());
            assertFalse(faded.merge(HostEvidence.NONE).mobile());
            HostEvidence quiet = cast.merge(HostEvidence.NONE).merge(HostEvidence.NONE).merge(HostEvidence.NONE);
            assertTrue(quiet.signals().isEmpty(), "link signals fade like mobile announcements");
            assertEquals(Set.of(HostEvidence.Signal.SMB), quiet.services().signals(), "probed services are kept");
            assertTrue(DeviceKind.ANDROID.mobile());
            assertTrue(DeviceKind.TABLET.mobile());
            assertFalse(DeviceKind.LAPTOP.mobile());
            assertEquals("iPhone", DeviceKind.IPHONE.label());
        }

        @Test
        @DisplayName("Un nuevo anuncio suma señales a las ya retenidas")
        void announcementsAccumulateSignals() {
            HostEvidence first = signals(HostEvidence.Signal.CAST);
            HostEvidence second = first.merge(signals(HostEvidence.Signal.SPOTIFY));
            assertEquals(Set.of(HostEvidence.Signal.CAST, HostEvidence.Signal.SPOTIFY), second.signals());
            assertEquals(0, second.misses());
        }
    }
}
