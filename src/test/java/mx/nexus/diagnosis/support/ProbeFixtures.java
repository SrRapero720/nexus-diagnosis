package mx.nexus.diagnosis.support;

import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.Finding;
import mx.nexus.diagnosis.data.FingerprintResult;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.LinkReport;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.SipAlgResult;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.TcpReport;
import mx.nexus.diagnosis.data.Tr064Result;
import mx.nexus.diagnosis.data.UpnpResult;
import java.util.List;

/** Resultados sintéticos de enlace, TCP, eventos, router y NAT que comparten las pruebas de la ventana y del reporte. */
public final class ProbeFixtures {
    /** Instante fijo de medición de los resultados del router y de la NAT. */
    public static final long AT = 1_700_000_000_000L;

    private ProbeFixtures() {}

    /** Devuelve un enlace Ethernet en half duplex (malo) y un Wi-Fi sano. */
    public static LinkReport link(final long at) {
        return new LinkReport(at, 1_000, List.of(
                new LinkReport.Port(12, "Ethernet", "Intel(R) Ethernet Controller I225-V", LinkReport.Medium.ETHERNET, true,
                        100_000_000L, 100_000_000L, 2_500_000_000L, LinkReport.Duplex.HALF, "", false, 12_000, 3, 0, 1, 0, 0.00025,
                        0.00008, "Intel 1.1.4.43", 0, -1, -1, -1, "", State.BAD,
                        List.of("Enlace en half duplex: probable desajuste de dúplex con el switch o router",
                                "Enlazado a 100 Mbps en una tarjeta de 2.50 Gbps: revisa el cable o el puerto")),
                new LinkReport.Port(13, "Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz", LinkReport.Medium.WIFI, false, -1, -1, -1,
                        LinkReport.Duplex.UNKNOWN, "", false, 0, 0, 0, 0, 0, 0, 0, "Intel 23.40", 0, -1, -1, -1, "", State.NEUTRAL,
                        List.of("Sin conexión Wi-Fi"))),
                State.BAD, "Ethernet: Enlace en half duplex: probable desajuste de dúplex con el switch o router");
    }

    /** Devuelve una salud TCP con retransmisión moderada y una conexión detallada. */
    public static TcpReport tcp(final long at) {
        return new TcpReport(TcpReport.Outcome.OK, at, 3_000, 40, 12, 5_000, 150, 0.03, 1, 20, 24, 3, 180, 9, 250, 40, 0, 1,
                List.of(new TcpReport.Flow(4_242, "chrome.exe", Ip.parse("192.168.1.10"), 50_123, Ip.parse("142.250.72.14"), 443,
                        900_000, 4_000_000, 3_000, 90, 0.03, 1, 12, 22, 3, 150, 8, 250, 30, 0)),
                State.AMBER, "Retransmisiones TCP moderadas: 3.0 % de los segmentos",
                List.of("1 conexión limitada por la ventana del receptor: el otro extremo o la aplicación no lee a tiempo"));
    }

    /** Devuelve una salud TCP sin elevación: deshabilitada, nunca un error. */
    public static TcpReport tcpNotElevated(final long at) {
        return new TcpReport(TcpReport.Outcome.NOT_ELEVATED, at, 3_000, 0, 0, 0, 0, 0, 0, 0, -1, -1, -1, -1, 0, 0, 0, 0, List.of(),
                State.DISABLED, "Requiere permisos de administrador", List.of());
    }

    /** Devuelve eventos con dos incidentes de enlace, un canal leído y otro deshabilitado. */
    public static EventReport events(final long at) {
        return new EventReport(at, 24 * 3_600_000L, List.of(
                new EventReport.Channel("System", EventReport.Status.READ, 0, 3, false),
                new EventReport.Channel("Microsoft-Windows-DNS-Client/Operational", EventReport.Status.DISABLED, 0, 0, false)),
                List.of(new EventReport.Event("System", 900, at - 60_000, 3, "Tcpip", 4202, EventReport.Category.LINK,
                                "El adaptador perdió la conexión y su configuración de red", true, "El sistema detectó que la red se desconectó."),
                        new EventReport.Event("System", 899, at - 120_000, 4, "Tcpip", 4201, EventReport.Category.LINK,
                                "El adaptador se conectó a la red", false, ""),
                        new EventReport.Event("System", 898, at - 600_000, 2, "Microsoft-Windows-Dhcp-Client", 1002,
                                EventReport.Category.DHCP, "El servidor DHCP rechazó la concesión (DHCPNAK)", true, "")),
                List.of(new EventReport.Count(EventReport.Category.LINK, 2, 0, 1, 2, 1),
                        new EventReport.Count(EventReport.Category.DHCP, 1, 1, 0, 1, 1)),
                State.AMBER, "Hubo errores de red en la última hora");
    }

    /** Devuelve una NAT moderada (cono restringido por puerto) sin CGNAT. */
    public static NatResult nat() {
        return new NatResult(NatResult.Mapping.ENDPOINT_INDEPENDENT, NatResult.Filtering.ADDRESS_PORT_DEPENDENT, NatResult.Hairpin.SUPPORTED,
                NatResult.Classic.PORT_RESTRICTED_CONE, NatResult.Gaming.MODERATE, Ip.parse("192.168.1.10"), 50_000,
                Ip.parse("187.191.7.29"), 61_000, false, false, "stun.voipgate.com", State.AMBER,
                "NAT Moderada (Cono restringido por puerto). Las conexiones entre jugadores funcionan con la mayoría.", AT);
    }

    /** Devuelve un SIP ALG detectado en dos servidores. */
    public static SipAlgResult sipAlg() {
        return new SipAlgResult(SipAlgResult.Verdict.DETECTED, State.BAD, "El router reescribe los mensajes SIP.",
                "Desactiva SIP ALG en el router y vuelve a medir.", 5_060, Ip.parse("187.191.7.29"),
                List.of(new SipAlgResult.Probe("sip.linphone.org", "UDP", 5_060, true, 200, List.of("Via: el puerto cambió")),
                        new SipAlgResult.Probe("sip.iptel.org", "TCP", 5_060, false, 0, List.of())), AT);
    }

    /** Devuelve un IGD con doble NAT y dos redirecciones, una permanente. */
    public static UpnpResult upnp() {
        return new UpnpResult(true, Ip.parse("192.168.1.1"), "EchoLife HG8145V5", "Huawei", "HG8145V5", "V5", "Linux UPnP/1.0 Huawei",
                1, Ip.parse("10.13.99.146"), "Connected", "IP_Routed", true, 86_400, "Ethernet", 100_000_000L, 500_000_000L,
                List.of(new UpnpResult.Mapping("UDP", 3074, Ip.parse("192.168.1.20"), 3074, "Xbox", true, 0, ""),
                        new UpnpResult.Mapping("TCP", 8080, Ip.parse("192.168.1.10"), 80, "Servidor web", true, 3_600, "")),
                false, true, false, List.of(new Finding(State.AMBER, "Doble NAT", "El router recibe la IP privada 10.13.99.146."),
                new Finding(State.NEUTRAL, "UPnP IGD activo", "Cualquier programa de la red puede abrir puertos.")),
                State.AMBER, "UPnP IGD activo en Huawei HG8145V5 (192.168.1.1). IP WAN 10.13.99.146. 2 redirecciones de puertos.", AT);
    }

    /** Devuelve un router sin TR-064. */
    public static Tr064Result tr064() {
        return new Tr064Result(false, Ip.parse("192.168.1.1"), 0, false, "", "", "", "", "", List.of(), List.of(), List.of(),
                State.NEUTRAL, "No disponible.", AT);
    }

    /** Devuelve la huella de un router Huawei con Telnet abierto (malo). */
    public static FingerprintResult router() {
        return new FingerprintResult(Ip.parse("192.168.1.1"), "Huawei", "HG8145V5", "", 90,
                List.of(new FingerprintResult.Evidence("UPnP", "Huawei HG8145V5", "Huawei", 30),
                        new FingerprintResult.Evidence("OUI", "Huawei Technologies", "Huawei", 15)),
                List.of(23, 80, 1900), List.of(new Finding(State.BAD, "Telnet abierto en el router", "Telnet envía usuario y contraseña sin cifrar."),
                new Finding(State.AMBER, "Administración solo por HTTP", "La página del router no usa HTTPS.")),
                State.BAD, "Router Huawei HG8145V5 (confianza 90 %). 2 observaciones de seguridad.", AT);
    }
}
