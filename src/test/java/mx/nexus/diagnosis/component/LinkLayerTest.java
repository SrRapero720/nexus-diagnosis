package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LinkReport;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.WifiLink;
import mx.nexus.diagnosis.data.WifiState;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.LinkNegotiation;
import mx.nexus.diagnosis.nativebridge.NicHardware;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica las reglas L1/L2 por puerto: dúplex, velocidad forzada o degradada, errores, descartes y el caso Wi-Fi. */
@DisplayName("Revisión de enlace L1/L2")
public class LinkLayerTest {
    private static final long MEGABIT = 1_000_000L, GIGABIT = 1_000_000_000L;
    private static final int ETHERNET = 14, WIFI = 9, PHYSICAL = 0x05, CONNECTED = 1, DISCONNECTED = 2;
    private static final String GUID = "{11111111-2222-3333-4444-555555555555}";
    private static final List<String> GIGABIT_CODES = List.of("0", "1", "2", "3", "4", "6");

    @Nested
    @DisplayName("Códigos *SpeedDuplex")
    class Codes {
        @Test
        @DisplayName("Los códigos estándar y los directos en Mbps dan su velocidad")
        void speedFromCodes() {
            assertEquals(0, LinkLayer.speed("0"));
            assertEquals(10 * MEGABIT, LinkLayer.speed("1"));
            assertEquals(100 * MEGABIT, LinkLayer.speed("4"));
            assertEquals(GIGABIT, LinkLayer.speed("6"));
            assertEquals(10 * GIGABIT, LinkLayer.speed("7"));
            assertEquals(100 * GIGABIT, LinkLayer.speed("10"));
            assertEquals(2_500 * MEGABIT, LinkLayer.speed("2500"));
            assertEquals(-1, LinkLayer.speed("11"));
            assertEquals(-1, LinkLayer.speed("auto"));
        }
    }

    @Nested
    @DisplayName("Reglas por puerto")
    class Rules {
        @Test
        @DisplayName("Ethernet en half duplex es un probable desajuste de dúplex")
        void halfDuplexIsBad() {
            final LinkReport.Port port = port(ethernet(100 * MEGABIT, 10_000, 0, 0), link(LinkNegotiation.DUPLEX_HALF, "0", "Auto"), null);
            assertEquals(State.BAD, port.state());
            assertEquals(LinkReport.Duplex.HALF, port.duplex());
            assertTrue(port.findings().getFirst().contains("half duplex"));
        }

        @Test
        @DisplayName("Velocidad forzada con errores es mala y sin errores es ámbar")
        void forcedSpeedDuplex() {
            final LinkReport.Port withErrors = port(ethernet(100 * MEGABIT, 10_000, 3, 0), link(LinkNegotiation.DUPLEX_FULL, "4", "100 Mbps Full Duplex"), null);
            assertEquals(State.BAD, withErrors.state());
            assertTrue(withErrors.forced());
            assertTrue(withErrors.findings().getFirst().contains("100 Mbps Full Duplex"));
            final LinkReport.Port clean = port(ethernet(GIGABIT, 10_000, 0, 0), link(LinkNegotiation.DUPLEX_FULL, "6", "1.0 Gbps Full Duplex"), null);
            assertEquals(State.AMBER, clean.state());
            assertTrue(clean.findings().getFirst().startsWith("Velocidad y dúplex forzados (1.0 Gbps Full Duplex)"));
        }

        @Test
        @DisplayName("Una tarjeta gigabit enlazada a 100 Mbps es ámbar")
        void degradedGigabitLinkIsAmber() {
            final LinkReport.Port port = port(ethernet(100 * MEGABIT, 10_000, 0, 0), link(LinkNegotiation.DUPLEX_FULL, "0", "Auto"), null);
            assertEquals(State.AMBER, port.state());
            assertEquals(GIGABIT, port.maxBps());
            assertEquals("Enlazado a 100 Mbps en una tarjeta de 1 Gbps: revisa el cable o el puerto", port.findings().getFirst());
        }

        @Test
        @DisplayName("La tasa de errores es ámbar sobre 0.1 % y mala sobre 1 %")
        void errorRatioThresholds() {
            final LinkNegotiation.Link auto = link(LinkNegotiation.DUPLEX_FULL, "0", "Auto");
            assertEquals(State.GOOD, port(ethernet(GIGABIT, 10_000, 5, 0), auto, null).state());
            assertEquals(State.AMBER, port(ethernet(GIGABIT, 10_000, 15, 5), auto, null).state());
            final LinkReport.Port bad = port(ethernet(GIGABIT, 10_000, 150, 50), auto, null);
            assertEquals(State.BAD, bad.state());
            assertEquals(0.02, bad.errorRatio(), 1e-9);
            assertEquals(150, bad.inErrors());
            assertEquals(50, bad.outErrors());
        }

        @Test
        @DisplayName("Errores con poco tráfico son ámbar y los descartes altos también")
        void lowTrafficErrorsAndDiscards() {
            final LinkNegotiation.Link auto = link(LinkNegotiation.DUPLEX_FULL, "0", "Auto");
            assertEquals(State.AMBER, port(ethernet(GIGABIT, 100, 1, 0), auto, null).state());
            final Iphlp.IfStats after = stats(7, "NIC", ETHERNET, CONNECTED, PHYSICAL, GIGABIT, 5_000, 5_000, 0, 0, 300, 0);
            final LinkReport.Port port = LinkLayer.port(after, baseline(7, ETHERNET), null, auto, null, null);
            assertEquals(State.AMBER, port.state());
            assertTrue(port.findings().getFirst().startsWith("Descartes altos"));
        }

        @Test
        @DisplayName("Un enlace correcto es bueno y describe velocidad y dúplex")
        void healthyLinkIsGood() {
            final LinkReport.Port port = port(ethernet(GIGABIT, 10_000, 0, 0), link(LinkNegotiation.DUPLEX_FULL, "0", "Auto"), null);
            assertEquals(State.GOOD, port.state());
            assertEquals("Enlace correcto a 1 Gbps full duplex", port.findings().getFirst());
            assertFalse(port.forced());
        }

        @Test
        @DisplayName("Un dispositivo con problema es malo")
        void deviceProblemIsBad() {
            final NicHardware.NicDevice device = new NicHardware.NicDevice("NIC", "Vendor", "PCI", "1.0", "2026-01-01", "Vendor", 10,
                    "No se puede iniciar (falló el inicio)");
            final LinkReport.Port port = port(ethernet(GIGABIT, 10_000, 0, 0), link(LinkNegotiation.DUPLEX_FULL, "0", "Auto"), device);
            assertEquals(State.BAD, port.state());
            assertEquals(10, port.problemCode());
        }

        @Test
        @DisplayName("En Wi-Fi no hay dúplex ni velocidad forzada y se informan PHY y señal")
        void wifiReportsRadioOnly() {
            final Iphlp.IfStats after = stats(9, "Wi-Fi", WIFI, CONNECTED, PHYSICAL, 866 * MEGABIT, 5_000, 5_000, 0, 0, 0, 0);
            final WifiLink radio = new WifiLink("Casa", Mac.parse("00:11:22:33:44:55"), "802.11ac", 80, 866_000, 780_000, "WPA2-PSK",
                    "CCMP (AES)", 36, "5 GHz");
            final LinkReport.Port port = LinkLayer.port(after, baseline(9, WIFI), null, link(LinkNegotiation.DUPLEX_HALF, "4", "100"), null, radio);
            assertEquals(LinkReport.Medium.WIFI, port.medium());
            assertEquals(LinkReport.Duplex.UNKNOWN, port.duplex());
            assertFalse(port.forced());
            assertEquals(State.GOOD, port.state());
            assertEquals(80, port.signalPct());
            assertEquals("802.11ac", port.phy());
        }
    }

    @Nested
    @DisplayName("Conjunto")
    class Report {
        @Test
        @DisplayName("Solo cuentan puertos físicos y el veredicto toma el peor puerto con enlace")
        void worstConnectedPhysicalPortDecides() {
            final Iphlp.IfStats half = stats(4, "Realtek", ETHERNET, CONNECTED, PHYSICAL, 100 * MEGABIT, 10_000, 10_000, 0, 0, 0, 0);
            final Iphlp.IfStats unplugged = stats(5, "Intel", ETHERNET, DISCONNECTED, PHYSICAL, -1, 0, 0, 0, 0, 0, 0);
            final Iphlp.IfStats filter = stats(6, "Realtek-WFP Native MAC Layer LightWeight Filter", ETHERNET, CONNECTED, 0, GIGABIT,
                    10_000, 10_000, 9_000, 0, 0, 0);
            final LinkNegotiation.Link link = new LinkNegotiation.Link(4, GUID, "Ethernet", "Realtek", 1, LinkNegotiation.DUPLEX_HALF,
                    100 * MEGABIT, 100 * MEGABIT, 100 * MEGABIT, ETHERNET, true, false, null);
            final LinkReport report = LinkLayer.assess(1, List.of(adapter(4, GUID)), List.of(link), List.of(),
                    List.of(baseline(4, ETHERNET), baseline(5, ETHERNET), baseline(6, ETHERNET)), List.of(half, unplugged, filter), 1_000,
                    new WifiState(false, false, null, List.of()));
            assertEquals(2, report.ports().size(), "filter interfaces have no hardware flag");
            assertEquals(State.BAD, report.state());
            assertTrue(report.verdict().startsWith("Ethernet 4: Enlace en half duplex"), report.verdict());
            assertEquals(State.NEUTRAL, report.ports().get(1).state());
        }

        @Test
        @DisplayName("Un índice reutilizado con otro GUID no toma el enlace negociado")
        void mismatchedGuidIgnoresTheLink() {
            final Iphlp.IfStats after = stats(4, "Realtek", ETHERNET, CONNECTED, PHYSICAL, GIGABIT, 10_000, 10_000, 0, 0, 0, 0);
            final LinkNegotiation.Link link = new LinkNegotiation.Link(4, "{99999999-2222-3333-4444-555555555555}", "Ethernet", "", 1,
                    LinkNegotiation.DUPLEX_HALF, GIGABIT, GIGABIT, GIGABIT, ETHERNET, true, false, null);
            final LinkReport report = LinkLayer.assess(1, List.of(adapter(4, GUID)), List.of(link), List.of(),
                    List.of(baseline(4, ETHERNET)), List.of(after), 1_000, null);
            assertEquals(LinkReport.Duplex.UNKNOWN, report.ports().getFirst().duplex());
            assertEquals(State.GOOD, report.state());
        }

        @Test
        @DisplayName("Sin puertos con enlace el veredicto es neutral")
        void noLinkIsNeutral() {
            final LinkReport report = LinkLayer.assess(1, List.of(), List.of(), List.of(), List.of(),
                    List.of(stats(5, "Intel", ETHERNET, DISCONNECTED, PHYSICAL, -1, 0, 0, 0, 0, 0, 0)), 1_000, null);
            assertEquals(State.NEUTRAL, report.state());
            assertEquals("Sin adaptadores físicos con enlace", report.verdict());
        }

        @Test
        @DisplayName("Una captura real devuelve solo puertos físicos Ethernet o Wi-Fi")
        void liveCaptureListsPhysicalPorts() {
            assumeTrue(System.getProperty("os.name", "").startsWith("Windows") && Iphlp.available(), "iphlpapi only exists on Windows");
            final LinkReport report = LinkLayer.capture(200);
            assertTrue(report.sampleMs() >= 200);
            for (final LinkReport.Port port: report.ports()) {
                assertFalse(port.findings().isEmpty());
                assertTrue(port.errorRatio() >= 0 && port.discardRatio() >= 0);
                if (port.medium() == LinkReport.Medium.WIFI) assertEquals(LinkReport.Duplex.UNKNOWN, port.duplex());
            }
        }
    }

    // PUERTO ETHERNET CONECTADO: before EN CERO Y after CON LOS PAQUETES Y ERRORES DE LA MUESTRA, REPARTIDOS ENTRE SENTIDOS
    private static Iphlp.IfStats ethernet(final long speed, final long packets, final long inErrors, final long outErrors) {
        return stats(4, "NIC", ETHERNET, CONNECTED, PHYSICAL, speed, packets / 2, packets - packets / 2, inErrors, outErrors, 0, 0);
    }

    private static LinkReport.Port port(final Iphlp.IfStats after, final LinkNegotiation.Link link, final NicHardware.NicDevice device) {
        return LinkLayer.port(after, baseline(after.ifIndex(), after.physicalMediumType()), adapter(after.ifIndex(), GUID), link, device, null);
    }

    private static LinkNegotiation.Link link(final int duplex, final String value, final String display) {
        return new LinkNegotiation.Link(4, GUID, "Ethernet", "NIC", 1, duplex, GIGABIT, GIGABIT, GIGABIT, ETHERNET, true, false,
                new LinkNegotiation.SpeedDuplex(value, display, GIGABIT_CODES, GIGABIT_CODES));
    }

    private static Iphlp.IfStats baseline(final int ifIndex, final int medium) {
        return stats(ifIndex, "NIC", medium, CONNECTED, PHYSICAL, GIGABIT, 0, 0, 0, 0, 0, 0);
    }

    private static Iphlp.IfStats stats(final int ifIndex, final String description, final int medium, final int connect, final int flags,
                                       final long speed, final long inPackets, final long outPackets, final long inErrors,
                                       final long outErrors, final long inDiscards, final long outDiscards) {
        return new Iphlp.IfStats(ifIndex, "Ethernet " + ifIndex, description, 0, medium, connect, 1, 1, flags, speed, speed, 0, inPackets,
                0, 0, 0, inErrors, inDiscards, 0, 0, outPackets, 0, 0, 0, outErrors, outDiscards);
    }

    private static Adapter adapter(final int ifIndex, final String guid) {
        return new Adapter("Ethernet " + ifIndex, "NIC", Mac.parse("00:11:22:33:44:0" + ifIndex), guid, Adapter.Category.ETHERNET, true, 6,
                ifIndex, ifIndex, GIGABIT, GIGABIT, 1500, 1500, 10, 10, true, Ip.parse("192.168.1.1"), "lan", List.of(), List.of(),
                List.of(), List.of(), Ip.parse("192.168.1.1"), null, false, false);
    }
}
