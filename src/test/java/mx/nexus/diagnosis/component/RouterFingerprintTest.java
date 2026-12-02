package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Finding;
import mx.nexus.diagnosis.data.FingerprintResult;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.ServiceInfo;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.Tr064Result;
import mx.nexus.diagnosis.data.UpnpResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica la huella del router: atribución de fabricante, confianza, modelo y observaciones de seguridad. */
@DisplayName("Huella del router")
public class RouterFingerprintTest {
    private static final RouterFingerprint.Landing NONE = RouterFingerprint.Landing.NONE;

    private static UpnpResult upnp(String manufacturer, String model, String number) {
        return new UpnpResult(true, Ip.parse("192.168.1.254"), manufacturer + " IGD", manufacturer, model, number,
                "Linux UPnP/1.0 miniupnpd/2.1", 1, null, "", "", true, 0, "", 0, 0, List.of(), false, false, false, List.of(), State.GOOD, "", 0);
    }

    private static Tr064Result tr064(String manufacturer, String model, String software) {
        return new Tr064Result(true, Ip.parse("192.168.178.1"), 49_000, true, manufacturer, model, "", software, "", List.of(), List.of(),
                List.of(), State.GOOD, "", 0);
    }

    private static List<String> titles(FingerprintResult result) {
        return result.findings().stream().map(Finding::title).toList();
    }

    @Nested
    @DisplayName("Identidad")
    class Identity {
        @Test
        @DisplayName("UPnP de Huawei en 192.168.1.254 suma la pista de Telmex y nombra el modelo")
        void huaweiWithIspHint() {
            final FingerprintResult result = RouterFingerprint.assess(Ip.parse("192.168.1.254"), null, NONE, ServiceInfo.NONE, List.of(80),
                    "", upnp("Huawei", "Huawei EchoLife Series", "HG8145V5"), null, "");
            assertEquals("Huawei", result.vendor());
            assertEquals("Huawei EchoLife Series HG8145V5", result.model());
            assertEquals(70, result.confidence());
            assertTrue(result.evidence().stream().anyMatch(item -> item.source().equals("Pista de operador") && item.weight() == 5));
        }

        @Test
        @DisplayName("TR-064 y UPnP coincidentes dan confianza total, modelo y firmware")
        void agreementGivesFullConfidence() {
            final FingerprintResult result = RouterFingerprint.assess(Ip.parse("192.168.178.1"), null, NONE, ServiceInfo.NONE, List.of(),
                    "", upnp("AVM Berlin", "FRITZ!Box 7590", "avm"), tr064("AVM", "FRITZ!Box 7590", "154.07.57"), "");
            assertEquals("AVM", result.vendor());
            assertEquals("FRITZ!Box 7590", result.model());
            assertEquals("154.07.57", result.firmware());
            assertEquals(100, result.confidence());
        }

        @Test
        @DisplayName("Ante señales en conflicto gana la más fuerte y la confianza baja")
        void conflictLowersConfidence() {
            final RouterFingerprint.Landing landing = new RouterFingerprint.Landing(200, "", "", "TP-Link Archer C6", "");
            final FingerprintResult result = RouterFingerprint.assess(Ip.parse("192.168.1.1"), null, landing, ServiceInfo.NONE, List.of(80),
                    "", upnp("ZTE Corporation", "ZXHN F670L", ""), null, "");
            assertEquals("ZTE", result.vendor());
            assertEquals(60, result.confidence());
        }

        @Test
        @DisplayName("Un título de portal de ZTE sin otras fuentes nombra el modelo con confianza baja")
        void zteTitleOnly() {
            final RouterFingerprint.Landing landing = new RouterFingerprint.Landing(200, "", "", "F670L", "");
            final FingerprintResult result = RouterFingerprint.assess(Ip.parse("192.168.1.1"), null, landing, ServiceInfo.NONE, List.of(80),
                    "", null, null, "");
            assertEquals("ZTE", result.vendor());
            assertEquals("F670L", result.model());
            assertEquals(50, result.confidence());
        }

        @Test
        @DisplayName("Un Server genérico y la versión de dnsmasq no inventan fabricante")
        void genericSoftwareNamesNoVendor() {
            final RouterFingerprint.Landing landing = new RouterFingerprint.Landing(200, "lighttpd/1.4.59", "", "", "");
            final FingerprintResult result = RouterFingerprint.assess(Ip.parse("192.168.1.1"), null, landing, ServiceInfo.NONE, List.of(80, 443),
                    "dnsmasq-2.89", null, null, "");
            assertEquals("", result.vendor());
            assertEquals(0, result.confidence());
            assertEquals(2, result.evidence().size());
            assertTrue(result.summary().startsWith("No se pudo identificar"));
        }

        @Test
        @DisplayName("El nombre NetBIOS de un router ASUS lo identifica como evidencia de peso medio")
        void netbiosNamesAsus() {
            final FingerprintResult result = RouterFingerprint.assess(Ip.parse("192.168.50.1"), null, NONE, ServiceInfo.NONE, List.of(80, 443),
                    "", null, null, "RT-AX88U");
            assertEquals("ASUS", result.vendor());
            assertEquals(20, result.confidence());
            assertTrue(result.evidence().stream().anyMatch(item -> item.source().equals("NetBIOS")));
        }

        @Test
        @DisplayName("Las palabras clave cortas exigen palabra completa y los modelos valen como prefijo")
        void vendorKeywords() {
            assertEquals("", RouterFingerprint.vendor("Aztec router"));
            assertEquals("ZTE", RouterFingerprint.vendor("zte corporation"));
            assertEquals("ZTE", RouterFingerprint.vendor("F660"));
            assertEquals("ASUS", RouterFingerprint.vendor("ASUSTek Computer Inc."));
            assertEquals("AVM", RouterFingerprint.vendor("FRITZ!Box 7530"));
            assertEquals("", RouterFingerprint.vendor("savmart"));
            assertEquals("TP-Link", RouterFingerprint.vendor("TP-LINK TECHNOLOGIES CO.,LTD."));
            assertEquals("Some Vendor Co.", RouterFingerprint.named("Some Vendor Co.,Ltd"));
        }
    }

    @Nested
    @DisplayName("Seguridad")
    class Security {
        @Test
        @DisplayName("Telnet, TR-069, HTTP sin cifrar y SNMP public se reportan")
        void exposedServices() {
            final ServiceInfo snmp = new ServiceInfo("", "router", "Linux router 4.1", "", false, List.of(), "SNMP");
            final FingerprintResult result = RouterFingerprint.assess(Ip.parse("192.168.1.1"), null, NONE, snmp, List.of(23, 80, 7547), "",
                    null, null, "");
            assertEquals(State.BAD, result.state());
            assertTrue(titles(result).containsAll(List.of("Telnet abierto en el router", "TR-069 responde en la red local",
                    "Administración solo por HTTP", "SNMP con la comunidad public")));
        }

        @Test
        @DisplayName("Un portal que redirige a HTTPS no cuenta como administración sin cifrar")
        void httpsRedirectIsSecure() {
            final RouterFingerprint.Landing landing = new RouterFingerprint.Landing(302, "", "", "", "https://192.168.1.1/");
            final FingerprintResult result = RouterFingerprint.assess(Ip.parse("192.168.1.1"), null, landing, ServiceInfo.NONE, List.of(80),
                    "", null, null, "");
            assertFalse(titles(result).contains("Administración solo por HTTP"));
            assertEquals(State.GOOD, result.state());
        }

        @Test
        @DisplayName("RomPager 4.07 es un servidor vulnerable y UPnP activo se informa")
        void vulnerableServerAndUpnp() {
            final RouterFingerprint.Landing landing = new RouterFingerprint.Landing(200, "RomPager/4.07 UPnP/1.0", "", "", "");
            final FingerprintResult result = RouterFingerprint.assess(Ip.parse("192.168.1.1"), null, landing, ServiceInfo.NONE, List.of(443),
                    "", upnp("ZyXEL", "VMG", ""), null, "");
            assertTrue(titles(result).containsAll(List.of("Servidor web vulnerable", "UPnP IGD habilitado")));
            assertEquals(State.BAD, result.state());
            assertEquals("Zyxel", result.vendor());
        }
    }

    @Test
    @DisplayName("En vivo: UPnP, TR-064 y la huella del gateway de la interfaz de pruebas")
    void live() {
        final Adapter nic = Diagnostics.selected(AdapterFacts.capture());
        final Ip gateway = nic == null ? null : nic.gatewayV4();
        final Ip source = gateway == null ? null : nic.localV4(gateway);
        assumeTrue(gateway != null && source != null && gateway.scope() == Ip.Scope.PRIVATE, "Sin gateway IPv4 privado");
        final UpnpResult upnp = Upnp.inspect(source, gateway, 2_500);
        final Tr064Result tr064 = Tr064.inspect(source, gateway, 1_500);
        final FingerprintResult result = RouterFingerprint.inspect(source, nic.ifIndex(), gateway, null, upnp, tr064, 1_500);
        assertNotNull(result.state());
        assertEquals(gateway, result.gateway());
        assertFalse(result.summary().isBlank());
        assertTrue(result.confidence() >= 0 && result.confidence() <= 100);
        assumeTrue(!result.openPorts().isEmpty(), "El gateway no aceptó conexiones TCP");
    }
}
