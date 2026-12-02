package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.ControlResult;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.NetfixResult;
import mx.nexus.diagnosis.data.VpnEntry;
import mx.nexus.diagnosis.nativebridge.NetAdapters;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.Win32Exception;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/**
 * Verifica que la fachada de control del sistema rechaza la entrada inválida y la falta de permisos antes de tocar
 * Windows, con mensajes en español, y que las reparaciones de red respetan la elevación. Ninguna prueba cambia el equipo.
 */
@DisplayName("Control del sistema")
public class SystemControlTest {
    private static final int INVALID = 87, DENIED = 5;

    @Nested
    @DisplayName("Salida única")
    class SoleUplink {
        private final Adapter wifi = nic("Wi-Fi", "Intel Wi-Fi 6 AX201", 71, 5, Adapter.Category.WIFI, "192.168.1.20", "192.168.1.1");
        private final Adapter ethernet = nic("Ethernet", "Realtek PCIe GbE", 6, 6, Adapter.Category.ETHERNET, "192.168.1.21", "192.168.1.1");
        private final Adapter vpn = nic("Oficina", "WAN Miniport (IKEv2)", 23, 9, Adapter.Category.TUNNEL, "10.10.0.5", "10.10.0.1");

        @Test
        @DisplayName("Un túnel nunca cuenta como otra salida: cortar la red que lo lleva exige force")
        void tunnelsAreNotAlternatives() {
            assertTrue(SystemControl.soleUplink(wifi, List.of(wifi, vpn), List.of(Ip.parse("192.168.1.20")), false));
            assertFalse(SystemControl.soleUplink(wifi, List.of(wifi, ethernet, vpn), List.of(), false), "Ethernet keeps the network up");
        }

        @Test
        @DisplayName("El adaptador físico de un conmutador Hyper-V lleva la salida de su vEthernet")
        void virtualSwitchMembersCarryTheirVethernet() {
            Adapter physical = nic("Ethernet 2", "Intel I219-V", 6, 3, Adapter.Category.ETHERNET, null, null);
            Adapter vethernet = nic("vEthernet (Externo)", "Hyper-V Virtual Ethernet Adapter", 6, 12, Adapter.Category.ETHERNET,
                    "192.168.1.30", "192.168.1.1");
            assertTrue(SystemControl.soleUplink(physical, List.of(physical, vethernet), List.of(), true));
            assertFalse(SystemControl.soleUplink(physical, List.of(physical, vethernet), List.of(), false), "not a member, nothing rides on it");
            Adapter bridge = nic("Puente de red", "Microsoft MAC Bridge Miniport", 209, 14, Adapter.Category.OTHER, "192.168.1.31", "192.168.1.1");
            assertTrue(SystemControl.soleUplink(physical, List.of(physical, bridge), List.of(), true));
            assertFalse(SystemControl.soleUplink(physical, List.of(physical, bridge, wifi), List.of(), true), "Wi-Fi still reaches the network");
        }

        @Test
        @DisplayName("El extremo local de una VPN RAS hace del adaptador su transporte aunque no tenga puerta de enlace")
        void rasEndpointMarksTheCarrier() {
            Adapter modem = nic("Módem", "Fibra ONT", 6, 7, Adapter.Category.ETHERNET, "100.70.1.2", null);
            assertTrue(SystemControl.soleUplink(modem, List.of(modem, vpn), List.of(Ip.parse("100.70.1.2")), false));
            assertFalse(SystemControl.soleUplink(modem, List.of(modem, vpn), List.of(), false));
        }

        private static Adapter nic(String name, String description, int ifType, int ifIndex, Adapter.Category category, String ip, String gateway) {
            return new Adapter(name, description, null, "{" + ifIndex + "}", category, true, ifType, ifIndex, 0, 0, 0, 1500, 1500, 10, 10,
                    false, null, "", ip == null ? List.of() : List.of(new AssignedIp(Ip.parse(ip), 24, 4, 1, 1)), List.of(), List.of(),
                    List.of(), gateway == null ? null : Ip.parse(gateway), null, false, false);
        }
    }

    @Nested
    @DisplayName("Entrada inválida")
    class Validation {
        @Test
        @DisplayName("Wi-Fi rechaza SSID y contraseñas fuera de la norma")
        void wifiInput() {
            assertInvalid(SystemControl.wifiJoin(null, "x".repeat(33), "clave-valida", true, false));
            assertInvalid(SystemControl.wifiJoin(null, "Red\u0007", "clave-valida", true, false));
            assertInvalid(SystemControl.wifiJoin(null, "Red", "corta", true, false));
            assertInvalid(SystemControl.wifiJoin(null, "Red", "ñandú-con-acentos", true, false));
            assertInvalid(SystemControl.wifiConnect(null, ""));
            assertInvalid(SystemControl.wifiForget(null, null));
        }

        @Test
        @DisplayName("VPN rechaza servidor, protocolo y clave precompartida inválidos")
        void vpnInput() {
            assertInvalid(SystemControl.vpnAdd("Oficina", "servidor con espacios", VpnEntry.Protocol.SSTP, null, null, null));
            assertInvalid(SystemControl.vpnAdd("Oficina", "vpn.example.com", VpnEntry.Protocol.AUTOMATIC, null, null, null));
            assertInvalid(SystemControl.vpnAdd("Oficina", "vpn.example.com", VpnEntry.Protocol.SSTP, null, null, "clave"));
            assertInvalid(SystemControl.vpnAdd("", "vpn.example.com", VpnEntry.Protocol.L2TP, null, null, "clave"));
            assertInvalid(SystemControl.vpnConnect("Oficina", "u".repeat(257), null));
            assertInvalid(SystemControl.vpnDisconnect(" "));
        }

        @Test
        @DisplayName("Proxy rechaza PAC que no es http o https y servidores con caracteres extraños")
        void proxyInput() {
            assertInvalid(SystemControl.proxy(false, "ftp://proxy/wpad.dat", null, null, false));
            assertInvalid(SystemControl.proxy(false, "no es una url", null, null, false));
            assertInvalid(SystemControl.proxy(false, null, "proxy local:8080", null, false));
            assertInvalid(SystemControl.proxy(false, null, "proxy:8080", "uno;\u0000dos", false));
            assertInvalid(SystemControl.proxy(false, "https://user:clave@proxy/wpad.dat", null, null, true));
        }

        @Test
        @DisplayName("Un PAC por http sin la confirmación del usuario nunca llega a Windows")
        void plainPacNeedsConfirmation() {
            ControlResult refused = SystemControl.proxy(false, "http://proxy.local/wpad.dat", null, null, false);
            assertFalse(refused.ok());
            assertEquals(-1, refused.code());
            assertTrue(refused.message().contains("https"), refused.message());
        }

        @Test
        @DisplayName("Punto de acceso, privacidad, adaptador y PAN rechazan argumentos vacíos")
        void otherInput() {
            assertInvalid(SystemControl.hotspotConfigure(null, null));
            assertInvalid(SystemControl.hotspotConfigure("x".repeat(33), null));
            assertInvalid(SystemControl.hotspotConfigure(null, "corta"));
            assertInvalid(SystemControl.netCategory(0, true));
            assertInvalid(SystemControl.binding(1, "ms tcpip", false, false));
            assertInvalid(SystemControl.adapter(0, NetAdapters.Action.DISABLE, false));
            assertInvalid(SystemControl.panConnect("no-es-una-direccion"));
        }
    }

    @Nested
    @DisplayName("Permisos")
    class Elevation {
        @Test
        @DisplayName("Sin elevación las acciones de sistema se niegan antes de llamar a Windows")
        void unelevatedActionsAreDenied() {
            assumeFalse(Privilege.elevated(), "process is elevated, the denial path does not apply");
            assertEquals(DENIED, SystemControl.adapter(1, NetAdapters.Action.DISABLE, false).code());
            assertEquals(DENIED, SystemControl.binding(1, "ms_tcpip6", false, false).code());
            assertEquals(DENIED, SystemControl.netCategory(1, true).code());
            assertEquals(DENIED, SystemControl.panAdapter(false).code());
            assertEquals(DENIED, SystemControl.panConnect("A0:B0:BD:F3:22:6A").code());
            assertEquals(DENIED, SystemControl.wifiForget(null, "Perfil").code());
            assertEquals(DENIED, SystemControl.wifiJoin(null, "Red", "clave-valida", false, false).code());
            assertEquals(DENIED, SystemControl.vpnAdd("Oficina", "vpn.example.com", VpnEntry.Protocol.IKEV2, "u", "p", null).code());
        }

        @Test
        @DisplayName("Sin elevación Netfix informa cada paso sin ejecutarlo y no pide reinicio")
        void unelevatedNetfixIsReported() {
            assumeFalse(Privilege.elevated(), "process is elevated, the denial path does not apply");
            NetfixResult result = Netfix.run(false, true, true, 0);
            assertEquals(2, result.steps().size());
            for (NetfixResult.Step step: result.steps()) assertEquals(DENIED, step.code(), step.toString());
            assertFalse(result.rebootRequired());
            assertFalse(result.ok());
        }

        @Test
        @DisplayName("Netfix sin pasos no hace nada")
        void emptyNetfix() {
            NetfixResult result = Netfix.run(false, false, false, 0);
            assertTrue(result.steps().isEmpty() && result.ok() && !result.rebootRequired());
        }
    }

    @Nested
    @DisplayName("Lectura y mensajes")
    class Reading {
        @Test
        @DisplayName("El texto de sistema de un código Win32 y de su HRESULT es el mismo mensaje")
        void win32Text() {
            String plain = Win32Exception.text(DENIED), wrapped = Win32Exception.text(0x80070005);
            assertTrue(plain.endsWith("(código 5)"), plain);
            assertEquals(plain.substring(0, plain.indexOf(" (código")), wrapped.substring(0, wrapped.indexOf(" (código")));
        }

        @Test
        @DisplayName("Las lecturas de la fachada responden sin lanzar en este equipo")
        void readsWork() throws IOException {
            assertTrue(SystemControl.vpnEntries().stream().allMatch(entry -> !entry.name().isBlank()));
            assertTrue(SystemControl.netProfiles().stream().allMatch(profile -> profile.ifIndex() > 0));
            assertTrue(SystemControl.bluetoothPan().links().stream().allMatch(link -> link.ifIndex() > 0));
        }
    }

    private static void assertInvalid(ControlResult result) {
        assertFalse(result.ok(), result.toString());
        assertEquals(INVALID, result.code(), result.toString());
        assertFalse(result.message().isBlank());
    }
}
