package mx.nexus.diagnosis.mcp;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Computer;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.DeviceKind;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.data.Segment;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Verifica las lecturas de red del MCP: resolución de adaptadores y dispositivos y la forma de sus filas. */
@DisplayName("Lecturas de red del MCP")
public class McpNetworkTest {
    static final Adapter ETHERNET = adapter("Ethernet", "{11111111-2222-3333-4444-555555555555}", 12, Adapter.Category.ETHERNET, true,
            List.of(new AssignedIp(Ip.parse("192.168.1.20"), 24, 4, 3, 3)), List.of(new AssignedIp(Ip.parse("fe80::1"), 64, 4, 4, 4),
                    new AssignedIp(Ip.parse("2806:2f0:71c0:f527::20"), 64, 4, 4, 5)), Ip.parse("192.168.1.1"));
    static final Adapter WIFI = adapter("Wi-Fi", "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}", 7, Adapter.Category.WIFI, true,
            List.of(new AssignedIp(Ip.parse("10.0.0.5"), 24, 4, 3, 3)), List.of(), Ip.parse("10.0.0.1"));
    static final Adapter VPN = adapter("Wi-Fi VPN", "{99999999-8888-7777-6666-555555555555}", 40, Adapter.Category.TUNNEL, false, List.of(), List.of(), null);

    @Nested
    @DisplayName("Adaptadores")
    class Adapters {
        @Test
        @DisplayName("Se resuelven por GUID con o sin llaves, ifIndex, alias exacto o parte única del alias")
        void resolution() {
            Adapter.Snapshot snapshot = new Adapter.Snapshot(List.of(ETHERNET, WIFI, VPN), ETHERNET, List.of());
            assertSame(ETHERNET, McpTools.adapter(snapshot, "11111111-2222-3333-4444-555555555555"));
            assertSame(ETHERNET, McpTools.adapter(snapshot, "{11111111-2222-3333-4444-555555555555}"));
            assertSame(WIFI, McpTools.adapter(snapshot, "7"));
            assertSame(WIFI, McpTools.adapter(snapshot, "wi-fi"));
            assertSame(ETHERNET, McpTools.adapter(snapshot, "ether"));
            IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class, () -> McpTools.adapter(snapshot, "bluetooth"));
            assertTrue(unknown.getMessage().contains("Ethernet (ifIndex 12)") && unknown.getMessage().contains("Wi-Fi (ifIndex 7)"), unknown.getMessage());
            IllegalArgumentException ambiguous = assertThrows(IllegalArgumentException.class, () -> McpTools.adapter(snapshot, "fi"));
            assertTrue(ambiguous.getMessage().startsWith("Ambiguous"), ambiguous.getMessage());
        }

        @Test
        @DisplayName("La fila concisa omite IPv6 de enlace local y marca el primario. La completa añade MTU y métricas")
        void rows() {
            Map<String, Object> concise = McpNetwork.adapterRow(ETHERNET, ETHERNET, false);
            assertEquals(List.of("192.168.1.20/24"), concise.get("ipv4"));
            assertEquals(List.of("2806:2f0:71c0:f527::20/64"), concise.get("ipv6"));
            assertEquals(true, concise.get("primary"));
            assertEquals(1000L, concise.get("speedMbps"));
            assertFalse(concise.containsKey("mtuV4"));
            Map<String, Object> full = McpNetwork.adapterRow(ETHERNET, WIFI, true);
            assertEquals(2, ((List<?>) full.get("ipv6")).size());
            assertEquals(1500, full.get("mtuV4"));
            assertFalse(full.containsKey("primary"));
        }
    }

    @Nested
    @DisplayName("Dispositivos")
    class Devices {
        @Test
        @DisplayName("Se encuentran por id, IP o MAC y uno repetido en dos redes pide la red")
        void find() {
            Computer computer = computer();
            assertEquals("printer", McpNetwork.find(computer, "mac:00:11:22:33:44:55", "").device().name());
            assertEquals("lan:12:ethernet", McpNetwork.find(computer, "192.168.1.60", "").segment().id());
            assertEquals("printer", McpNetwork.find(computer, "00-11-22-33-44-55", "").device().name());
            IllegalArgumentException repeated = assertThrows(IllegalArgumentException.class, () -> McpNetwork.find(computer, "10.0.0.9", ""));
            assertTrue(repeated.getMessage().contains("lan:7:wifi") && repeated.getMessage().contains("vpn:40:vpn"), repeated.getMessage());
            assertEquals("vpn:40:vpn", McpNetwork.find(computer, "10.0.0.9", "vpn:40:vpn").segment().id());
            IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class, () -> McpNetwork.find(computer, "192.168.9.9", ""));
            assertTrue(unknown.getMessage().contains("nexus_devices"), unknown.getMessage());
        }

        @Test
        @DisplayName("La fila lleva id estable, red, tipo y solo la presencia distinta de observada")
        void rows() {
            Computer computer = computer();
            Segment lan = computer.adapters().getFirst().networks().getFirst();
            Map<String, Object> row = McpNetwork.deviceRow(lan, lan.devices().getFirst());
            assertEquals("mac:00:11:22:33:44:55", row.get("id"));
            assertEquals("printer", row.get("kind"));
            assertFalse(row.containsKey("presence"));
            Map<String, Object> segment = McpNetwork.segmentRow(computer.adapters().getFirst(), lan);
            assertEquals("192.168.1.0/24", String.valueOf(segment.get("prefix")));
            assertEquals(1, segment.get("devices"));
        }
    }

    // UNA LAN CON UNA IMPRESORA Y LA MISMA IP PRIVADA EN WI-FI Y EN UNA VPN
    static Computer computer() {
        Device printer = device("mac:00:11:22:33:44:55", "192.168.1.60", Mac.parse("00:11:22:33:44:55"), "printer", DeviceKind.PRINTER);
        Segment lan = segment("lan:12:ethernet", "192.168.1.0/24", List.of(printer));
        Segment wifi = segment("lan:7:wifi", "10.0.0.0/24", List.of(device("ip:10.0.0.9@lan:7:wifi", "10.0.0.9", null, "laptop", DeviceKind.LAPTOP)));
        Segment vpn = segment("vpn:40:vpn", "10.0.0.0/24", List.of(device("ip:10.0.0.9@vpn:40:vpn", "10.0.0.9", null, "server", DeviceKind.COMPUTER)));
        return new Computer(7, 1_700_000_000_000L, List.of(new Computer.Link(ETHERNET, List.of(lan), List.of()),
                new Computer.Link(WIFI, List.of(wifi), List.of()), new Computer.Link(VPN, List.of(vpn), List.of())));
    }

    static Device device(String id, String ip, Mac mac, String name, DeviceKind kind) {
        return new Device(id, Ip.parse(ip), mac, false, null, null, List.of(), name, kind, "", "Vendor", HostEvidence.NONE,
                Device.Presence.OBSERVED, 1_700_000_000_000L, 0);
    }

    static Segment segment(String id, String prefix, List<Device> devices) {
        return new Segment(id, "", Prefix.parse(prefix), id, Segment.Kind.LAN, Segment.Layout.CHAIN, 0, devices, List.of(), "", "");
    }

    static Adapter adapter(String name, String guid, int index, Adapter.Category category, boolean up, List<AssignedIp> v4, List<AssignedIp> v6, Ip gateway) {
        return new Adapter(name, name + " adapter", Mac.parse("02:00:00:00:00:" + String.format("%02x", index)), guid, category, up, 6, index, index,
                1_000_000_000L, 1_000_000_000L, 1500, 1480, 25, 25, true, null, "", v4, v6, List.of(Ip.parse("1.1.1.1")), List.of(), gateway, null, false, false);
    }
}
