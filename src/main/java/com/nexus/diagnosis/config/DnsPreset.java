package com.nexus.diagnosis.config;

import java.util.List;

// PREAJUSTES PÚBLICOS COMPARTIDOS POR LAS VISTAS Y LA CONFIGURACIÓN.
public enum DnsPreset {
    CLOUDFLARE("Cloudflare", List.of("1.1.1.1", "1.0.0.1"),
            List.of("2606:4700:4700::1111", "2606:4700:4700::1001"),
            "Resolución estándar sin filtro de contenido."),
    GOOGLE("Google", List.of("8.8.8.8", "8.8.4.4"),
            List.of("2001:4860:4860::8888", "2001:4860:4860::8844"),
            "Resolución pública estándar de Google."),
    QUAD9("Quad9", List.of("9.9.9.9", "149.112.112.112"),
            List.of("2620:fe::fe", "2620:fe::9"),
            "Bloquea malware y valida DNSSEC."),
    ADGUARD("AdGuard", List.of("94.140.14.14", "94.140.15.15"),
            List.of("2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"),
            "Perfil estándar: bloquea anuncios, rastreadores y phishing."),
    OPENDNS("OpenDNS", List.of("208.67.222.222", "208.67.220.220"),
            List.of("2620:119:35::35", "2620:119:53::53"),
            "Servicio público de OpenDNS, integrado en Cisco Umbrella."),
    VERISIGN("Verisign", List.of("64.6.64.6", "64.6.65.6"),
            List.of("2620:74:1b::1:1", "2620:74:1c::2:2"),
            "Servicio Public DNS original; fue transferido a Neustar en 2020.");

    private final String label;
    private final List<String> ipv4;
    private final List<String> ipv6;
    private final String description;

    DnsPreset(String label, List<String> ipv4, List<String> ipv6, String description) {
        this.label = label;
        this.ipv4 = List.copyOf(ipv4);
        this.ipv6 = List.copyOf(ipv6);
        this.description = description;
    }

    public String label() {
        return label;
    }

    public List<String> ipv4() {
        return ipv4;
    }

    public List<String> ipv6() {
        return ipv6;
    }

    public String description() {
        return description;
    }
}
