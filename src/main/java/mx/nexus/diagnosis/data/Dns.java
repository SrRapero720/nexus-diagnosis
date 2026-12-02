package mx.nexus.diagnosis.data;

import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

/**
 * Resolutor DNS: un proveedor público con sus servidores IPv4/IPv6 o un servidor que configuró el usuario.
 * Los proveedores conocidos son constantes de esta clase y {@link #PRESETS} los reúne en orden de presentación.
 *
 * @param name nombre visible del resolutor
 * @param servers direcciones de los servidores en orden de preferencia, IPv4 antes que IPv6
 * @param tls nombre del certificado de su servicio cifrado (DNS sobre HTTPS/TLS); vacío si no ofrece uno
 * @param description resumen visible de la política del proveedor; vacío en los servidores del usuario
 */
public record Dns(String name, List<Ip> servers, String tls, String description) {
    /** Cloudflare 1.1.1.1. */
    public static final Dns CLOUDFLARE = new Dns("Cloudflare", ips("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
            "cloudflare-dns.com", "Resolución estándar sin filtro de contenido.");
    /** Google Public DNS. */
    public static final Dns GOOGLE = new Dns("Google", ips("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"),
            "dns.google", "Resolución pública estándar de Google.");
    /** Quad9. */
    public static final Dns QUAD9 = new Dns("Quad9", ips("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"),
            "dns.quad9.net", "Bloquea malware y valida DNSSEC.");
    /** AdGuard DNS, perfil estándar. */
    public static final Dns ADGUARD = new Dns("AdGuard", ips("94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"),
            "dns.adguard-dns.com", "Perfil estándar: bloquea anuncios, rastreadores y phishing.");
    /** OpenDNS (Cisco Umbrella). */
    public static final Dns OPENDNS = new Dns("OpenDNS", ips("208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53"),
            "doh.opendns.com", "Servicio público de OpenDNS, integrado en Cisco Umbrella.");
    /** Verisign Public DNS, sin servicio cifrado. */
    public static final Dns VERISIGN = new Dns("Verisign", ips("64.6.64.6", "64.6.65.6", "2620:74:1b::1:1", "2620:74:1c::2:2"),
            "", "Servicio Public DNS original; fue transferido a Neustar en 2020.");
    /** Proveedores públicos en el orden en que se ofrecen al usuario. */
    public static final List<Dns> PRESETS = List.of(CLOUDFLARE, GOOGLE, QUAD9, ADGUARD, OPENDNS, VERISIGN);
    /**
     * Resolutores de referencia: sus servidores primarios son las comprobaciones DNS predeterminadas y las anclas
     * públicas de ruta (MTU, latencia), porque responden desde redes de todo el mundo.
     */
    public static final List<Dns> ANCHORS = List.of(CLOUDFLARE, GOOGLE, QUAD9);

    /** Valida el nombre y los servidores, y normaliza TLS y descripción nulos a vacío. */
    public Dns {
        if (name == null || name.isBlank() || servers == null || servers.isEmpty() || servers.stream().anyMatch(Objects::isNull))
            throw new IllegalArgumentException("A DNS resolver needs a name and at least one server");
        servers = List.copyOf(servers);
        tls = tls == null ? "" : tls;
        description = description == null ? "" : description;
    }

    /**
     * Resolutor con nombre del usuario; si todos sus servidores pertenecen al mismo proveedor conocido hereda su
     * nombre TLS.
     */
    public static Dns of(String name, List<Ip> servers) {
        Dns preset = servers == null || servers.isEmpty() ? null : preset(servers.getFirst());
        boolean owned = preset != null && servers.stream().allMatch(server -> preset.equals(preset(server)));
        return new Dns(name, servers, owned ? preset.tls : "", "");
    }

    /** Proveedor conocido que opera la dirección indicada, sin importar su zona ni su forma mapeada; null si no es de ninguno. */
    public static Dns preset(Ip server) {
        if (server == null) return null;
        for (Dns preset: PRESETS) if (preset.servers.contains(server.identity())) return preset;
        return null;
    }

    /** Servidores IPv4 en orden de preferencia. */
    public List<Ip> v4() {
        return servers.stream().filter(ip -> !ip.v6()).toList();
    }

    /** Servidores IPv6 en orden de preferencia. */
    public List<Ip> v6() {
        return servers.stream().filter(Ip::v6).toList();
    }

    /** Primer servidor de la familia pedida, o null si el resolutor no tiene ninguno. */
    public Ip primary(boolean v6) {
        for (Ip server: servers) if (server.v6() == v6) return server;
        return null;
    }

    private static List<Ip> ips(String... literals) {
        return Stream.of(literals).map(Ip::parse).toList();
    }
}
