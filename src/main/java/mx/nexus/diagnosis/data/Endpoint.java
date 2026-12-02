package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Destino externo con nombre: un host (IP literal o nombre DNS) y su puerto; 0 cuando el protocolo no usa puerto (ICMP).
 * Los destinos fijos del programa son constantes de esta clase; ninguna otra clase repite sus hosts.
 *
 * @param name nombre visible del destino
 * @param host IP literal o nombre DNS válido
 * @param port puerto TCP/UDP, o 0 si no aplica
 */
public record Endpoint(String name, String host, int port) {
    /** Puerto estándar de iperf3. */
    public static final int IPERF_PORT = 5201;
    /** Servidor iperf3 público de DataPacket en Querétaro; destino predeterminado de ancho de banda. */
    public static final Endpoint IPERF_QRO = new Endpoint("Querétaro, DataPacket iPerf", "121.127.43.65", IPERF_PORT);
    /** Servidor iperf3 público de DataPacket en Dallas. */
    public static final Endpoint IPERF_DALLAS = new Endpoint("Dallas, TX, DataPacket iPerf", "89.187.164.1", IPERF_PORT);
    /** Servidores iperf3 ofrecidos al usuario, en orden de presentación. */
    public static final List<Endpoint> IPERF = List.of(IPERF_QRO, IPERF_DALLAS);

    /** Destino predeterminado de ping: un servidor de juego en Texas, sensible a la latencia real. */
    public static final Endpoint PING = new Endpoint("Kinetic Panel, Texas", "usc-tx-p25-a10-s.kineticpanel.net", 0);
    /** Destino predeterminado de traceroute: el servidor primario de Cloudflare. */
    public static final Endpoint TRACE = new Endpoint(Dns.CLOUDFLARE.name(), Dns.CLOUDFLARE.primary(false).text(), 0);

    // STUN DEVUELVE LA IP Y EL PUERTO PUBLICOS CON LOS QUE EL NAT TRADUJO UN FLUJO UDP; ASI SE VE CADA SALIDA WAN
    /** Servidor STUN de Cloudflare. */
    public static final Endpoint STUN_CLOUDFLARE = new Endpoint("Cloudflare STUN", "stun.cloudflare.com", 3478);
    /** Servidor STUN de Google. */
    public static final Endpoint STUN_GOOGLE = new Endpoint("Google STUN", "stun.l.google.com", 19302);
    /** Servidor STUN global de Twilio. */
    public static final Endpoint STUN_TWILIO = new Endpoint("Twilio STUN", "global.stun.twilio.com", 3478);
    /** Servidor STUN de Nextcloud. */
    public static final Endpoint STUN_NEXTCLOUD = new Endpoint("Nextcloud STUN", "stun.nextcloud.com", 3478);
    /** Servidor STUN de Nextcloud en el puerto 443: mismo host, otro destino para un balanceador que elige por destino. */
    public static final Endpoint STUN_NEXTCLOUD_443 = new Endpoint("Nextcloud STUN 443", "stun.nextcloud.com", 443);
    /** Servidor STUN de sipgate. */
    public static final Endpoint STUN_SIPGATE = new Endpoint("sipgate STUN", "stun.sipgate.net", 3478);
    /** Servidor STUN de BlackBerry. */
    public static final Endpoint STUN_BLACKBERRY = new Endpoint("BlackBerry STUN", "stun.voip.blackberry.com", 3478);
    /** Servidor STUN de FreeSWITCH. */
    public static final Endpoint STUN_FREESWITCH = new Endpoint("FreeSWITCH STUN", "stun.freeswitch.org", 3478);
    /** Servidor STUN de Sonetel. */
    public static final Endpoint STUN_SONETEL = new Endpoint("Sonetel STUN", "stun.sonetel.com", 3478);
    /** Servidor STUN de Antisip. */
    public static final Endpoint STUN_ANTISIP = new Endpoint("Antisip STUN", "stun.antisip.com", 3478);
    /** Servidor STUN de Linphone. */
    public static final Endpoint STUN_LINPHONE = new Endpoint("Linphone STUN", "stun.linphone.org", 3478);
    /** Servidor STUN de SIPTRUNK. */
    public static final Endpoint STUN_SIPTRUNK = new Endpoint("SIPTRUNK STUN", "stun.siptrunk.com", 3478);
    /** Servidor STUN de Voys. */
    public static final Endpoint STUN_VOYS = new Endpoint("Voys STUN", "stun.voys.nl", 3478);
    /** Servidor STUN de IONOS (1&amp;1). */
    public static final Endpoint STUN_IONOS = new Endpoint("IONOS STUN", "stun.1und1.de", 3478);
    /** Servidor STUN de ULS. */
    public static final Endpoint STUN_ULS = new Endpoint("ULS STUN", "stun.uls.co.za", 3478);
    /** Servidor STUN de Solcon. */
    public static final Endpoint STUN_SOLCON = new Endpoint("Solcon STUN", "stun.solcon.nl", 3478);
    /**
     * Servidores STUN que consulta el validador WAN, en orden de preferencia: muchos destinos distintos, porque un router
     * que elige la WAN por destino solo revela cada salida ante destinos diferentes.
     */
    public static final List<Endpoint> STUN = List.of(STUN_CLOUDFLARE, STUN_GOOGLE, STUN_TWILIO, STUN_NEXTCLOUD, STUN_NEXTCLOUD_443,
            STUN_SIPGATE, STUN_BLACKBERRY, STUN_FREESWITCH, STUN_SONETEL, STUN_ANTISIP, STUN_LINPHONE, STUN_SIPTRUNK, STUN_VOYS,
            STUN_IONOS, STUN_ULS, STUN_SOLCON);

    // RFC 5780 Y RFC 3489: SERVIDORES CON UNA SEGUNDA IP QUE RESPONDEN DESDE OTRA DIRECCION O PUERTO SI SE LES PIDE
    /** Servidor STUN de VoIPGATE con dirección alterna en otra IP (RFC 5780). */
    public static final Endpoint STUN_VOIPGATE = new Endpoint("VoIPGATE STUN", "stun.voipgate.com", 3478);
    /** Servidor STUN de sip.us con dirección alterna en otra IP (RFC 5780). */
    public static final Endpoint STUN_SIPUS = new Endpoint("sip.us STUN", "stun.sip.us", 3478);
    /** Servidor STUN clásico (RFC 3489) de Telekom con CHANGED-ADDRESS. */
    public static final Endpoint STUN_TONLINE = new Endpoint("Telekom STUN", "stun.t-online.de", 3478);
    /** Servidor STUN clásico (RFC 3489) de 12connect con CHANGED-ADDRESS. */
    public static final Endpoint STUN_12CONNECT = new Endpoint("12connect STUN", "stun.12connect.com", 3478);
    /** Servidor STUN clásico (RFC 3489) de VoipBuster con CHANGED-ADDRESS. */
    public static final Endpoint STUN_VOIPBUSTER = new Endpoint("VoipBuster STUN", "stun.voipbuster.com", 3478);
    /** Servidor STUN clásico (RFC 3489) de Poivy con CHANGED-ADDRESS. */
    public static final Endpoint STUN_POIVY = new Endpoint("Poivy STUN", "stun.poivy.com", 3478);
    /** Servidor STUN clásico (RFC 3489) de Nexphone con CHANGED-ADDRESS. */
    public static final Endpoint STUN_NEXPHONE = new Endpoint("Nexphone STUN", "stun.nexphone.ch", 3478);
    /**
     * Servidores para clasificar el NAT (RFC 5780), en orden de preferencia: primero los que tienen otra IP y al final
     * Nextcloud e IONOS, que solo cambian de puerto y sirven para distinguir el filtrado por puerto. La lista caduca, por
     * eso cada servidor se verifica al medir.
     */
    public static final List<Endpoint> STUN_NAT = List.of(STUN_VOIPGATE, STUN_SIPUS, STUN_TONLINE, STUN_12CONNECT,
            STUN_VOIPBUSTER, STUN_POIVY, STUN_NEXPHONE, STUN_NEXTCLOUD, STUN_IONOS);

    // SIP: SERVIDORES PUBLICOS QUE RESPONDEN OPTIONS SIN REGISTRO. LA CABECERA Via DE LA RESPUESTA DELATA A UN SIP ALG
    /** Proxy SIP de Linphone. */
    public static final Endpoint SIP_LINPHONE = new Endpoint("Linphone SIP", "sip.linphone.org", 5060);
    /** Proxy SIP Thor de AG Projects. */
    public static final Endpoint SIP_SIPTHOR = new Endpoint("SIP Thor", "proxy.sipthor.net", 5060);
    /** Proxy SIP de iptel.org. */
    public static final Endpoint SIP_IPTEL = new Endpoint("iptel.org SIP", "iptel.org", 5060);
    /** Proxy SIP de Callcentric. */
    public static final Endpoint SIP_CALLCENTRIC = new Endpoint("Callcentric SIP", "sip.callcentric.com", 5060);
    /** Proxy SIP de Telnyx. */
    public static final Endpoint SIP_TELNYX = new Endpoint("Telnyx SIP", "sip.telnyx.com", 5060);
    /** Proxy SIP de Sipnet. */
    public static final Endpoint SIP_SIPNET = new Endpoint("Sipnet SIP", "sip.sipnet.ru", 5060);
    /** Proxy SIP de Vonage. */
    public static final Endpoint SIP_VONAGE = new Endpoint("Vonage SIP", "sip.vonage.com", 5060);
    /** Proxy SIP de sipgate que solo responde por UDP. */
    public static final Endpoint SIP_SIPGATE = new Endpoint("sipgate SIP", "sipgate.de", 5060);
    /** Servidores SIP consultados por la prueba de SIP ALG, en orden de preferencia. */
    public static final List<Endpoint> SIP = List.of(SIP_LINPHONE, SIP_SIPTHOR, SIP_IPTEL, SIP_CALLCENTRIC, SIP_TELNYX,
            SIP_SIPNET, SIP_VONAGE, SIP_SIPGATE);
    /** Callcentric en UDP 5080: control fuera del puerto 5060 que vigila un SIP ALG. */
    public static final Endpoint SIP_CALLCENTRIC_5080 = new Endpoint("Callcentric SIP 5080", "sip.callcentric.com", 5080);

    /** Nombre que OpenDNS responde con la IP pública de quien pregunta. */
    public static final Endpoint OPENDNS_MYIP = new Endpoint("OpenDNS myip", "myip.opendns.com", 53);
    /** Nombre TXT de clase CHAOS que Cloudflare responde con la IP pública de quien pregunta. */
    public static final Endpoint CLOUDFLARE_WHOAMI = new Endpoint("Cloudflare whoami", "whoami.cloudflare", 53);
    /** Respaldo HTTPS de ipify que devuelve la IP pública IPv4. */
    public static final Endpoint IPIFY_V4 = new Endpoint("ipify IPv4", "api.ipify.org", 443);
    /** Respaldo HTTPS de ipify que devuelve la IP pública IPv6. */
    public static final Endpoint IPIFY_V6 = new Endpoint("ipify IPv6", "api6.ipify.org", 443);
    /** Pasarela RDAP que redirige al registro regional dueño de cada IP. */
    public static final Endpoint RDAP = new Endpoint("RDAP", "rdap.org", 443);
    /** Zona DNS de Team Cymru que asocia una IPv4 con su sistema autónomo. */
    public static final Endpoint CYMRU_V4 = new Endpoint("Team Cymru IPv4", "origin.asn.cymru.com", 53);
    /** Zona DNS de Team Cymru que asocia una IPv6 con su sistema autónomo. */
    public static final Endpoint CYMRU_V6 = new Endpoint("Team Cymru IPv6", "origin6.asn.cymru.com", 53);
    /** Zona DNS de Team Cymru con el nombre de cada sistema autónomo. */
    public static final Endpoint CYMRU_AS = new Endpoint("Team Cymru AS", "asn.cymru.com", 53);

    /** Sitio de Google para doble pila e inspección TLS. */
    public static final Endpoint GOOGLE_WEB = new Endpoint("Google", "google.com", 443);
    /** Sitio de Cloudflare para doble pila e inspección TLS; su zona está firmada con DNSSEC. */
    public static final Endpoint CLOUDFLARE_WEB = new Endpoint("Cloudflare", "cloudflare.com", 443);
    /** Sitio de Wikipedia para doble pila e inspección TLS. */
    public static final Endpoint WIKIPEDIA = new Endpoint("Wikipedia", "wikipedia.org", 443);
    /** Sitios con IPv4 e IPv6 que siempre participan en la comprobación de doble pila y en la inspección TLS. */
    public static final List<Endpoint> DUAL_STACK = List.of(GOOGLE_WEB, CLOUDFLARE_WEB, WIKIPEDIA);

    // EL ANCLA COMPARA RESPUESTAS ENTRE RESOLUTORES; LA ZONA FIRMADA DEBE VALIDAR Y LA ROTA DEBE FALLAR CON DNSSEC
    /** Nombre estable que todos los resolutores deben responder igual; destino predeterminado de la comprobación DNS. */
    public static final Endpoint DNS_ANCHOR = new Endpoint("Ancla DNS", "example.com", 53);
    /** Zona firmada con DNSSEC válido: un resolutor que valida devuelve la bandera AD. */
    public static final Endpoint DNSSEC_SIGNED = new Endpoint("Zona DNSSEC firmada", CLOUDFLARE_WEB.host, 53);
    /** Zona con firma DNSSEC rota a propósito: un resolutor que valida responde SERVFAIL. */
    public static final Endpoint DNSSEC_BOGUS = new Endpoint("Zona DNSSEC rota", "dnssec-failed.org", 53);

    // mDNS (RFC 6762) PREGUNTA POR NOMBRES .local A UN GRUPO MULTICAST DEL ENLACE EN VEZ DE A UN SERVIDOR DNS
    /** Grupo multicast IPv4 de mDNS. */
    public static final Endpoint MDNS_V4 = new Endpoint("mDNS", "224.0.0.251", 5353);
    /** Grupo multicast IPv6 de mDNS con alcance de enlace. */
    public static final Endpoint MDNS_V6 = new Endpoint("mDNS IPv6", "ff02::fb", 5353);
    /** Grupo multicast IPv4 de SSDP (UPnP), al que se envía el M-SEARCH. */
    public static final Endpoint SSDP_V4 = new Endpoint("SSDP", "239.255.255.250", 1900);

    /** Valida el nombre, el host y el rango del puerto. */
    public Endpoint {
        if (name == null || name.isBlank() || !validHost(host) || port < 0 || port > 65_535)
            throw new IllegalArgumentException("Invalid endpoint: " + name + " " + host + ":" + port);
    }

    /** Verdadero si el host es una IP literal o un nombre DNS válido, sin espacios alrededor. */
    public static boolean validHost(String host) {
        if (host == null || host.isBlank() || !host.equals(host.strip())) return false;
        // UN TEXTO SOLO DE DIGITOS Y PUNTOS QUE NO ES UNA IPV4 ESTRICTA NUNCA SE ACEPTA COMO NOMBRE
        return Ip.parse(host) != null || !host.matches("[0-9.]+") && validName(host);
    }

    /**
     * Verdadero si el texto es un nombre DNS: etiquetas de 1 a 63 letras, dígitos o guiones que no empiezan ni
     * terminan en guion, hasta 253 caracteres y con un punto final opcional.
     */
    public static boolean validName(String host) {
        if (host == null || host.isBlank() || host.length() > 253) return false;
        String name = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        for (String label: name.split("\\.", -1))
            if (!label.matches("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")) return false;
        return true;
    }

    /** Servidor iPerf predefinido con ese host (sin distinguir mayúsculas) y puerto; null si ninguno coincide. */
    public static Endpoint iperf(String host, int port) {
        for (Endpoint preset: IPERF) if (preset.host.equalsIgnoreCase(host) && preset.port == port) return preset;
        return null;
    }

    /** El host como dirección si es una IP literal; null si es un nombre que requiere DNS. */
    public Ip ip() {
        return Ip.parse(host);
    }
}
