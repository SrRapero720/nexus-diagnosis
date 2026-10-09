package mx.nexus.diagnosis.backend.result;

// EVIDENCIA ESTRUCTURADA QUE EXPLICA EL ORIGEN DE LA IPV6 GLOBAL Y LA IDENTIDAD ANDROID DE UN HOST.
public record HostEvidence(Ipv6Source ipv6Source, boolean adbConnect, boolean adbPairing, boolean adbLegacy,
                           String model, String announcedName, int adbMisses, ServiceInfo services) {
    private static final int MAX_ADB_MISSES = 3;
    public static final HostEvidence NONE = new HostEvidence(Ipv6Source.NONE, false, false, false, "", "", 0, ServiceInfo.NONE);

    public HostEvidence {
        ipv6Source = ipv6Source == null ? Ipv6Source.NONE : ipv6Source;
        model = clean(model);
        announcedName = clean(announcedName);
        adbMisses = Math.max(0, Math.min(MAX_ADB_MISSES, adbMisses));
        services = services == null ? ServiceInfo.NONE : services;
    }

    public HostEvidence(Ipv6Source ipv6Source, boolean adbConnect, boolean adbPairing, boolean adbLegacy,
                        String model, String announcedName) {
        this(ipv6Source, adbConnect, adbPairing, adbLegacy, model, announcedName, 0, ServiceInfo.NONE);
    }

    public enum Ipv6Source {
        NONE, ADAPTER, OBSERVED, EUI64_ICMP, REMOTE_SNMP
    }

    public boolean android() {
        return adbConnect || adbPairing || adbLegacy;
    }

    public HostEvidence withIpv6(Ipv6Source source) {
        return new HostEvidence(source, adbConnect, adbPairing, adbLegacy, model, announcedName, adbMisses, services);
    }

    public HostEvidence withAdb(boolean connect, boolean pairing, boolean legacy, String detectedModel,
                                String detectedName) {
        return new HostEvidence(ipv6Source, connect, pairing, legacy, detectedModel, detectedName, 0, services);
    }

    public HostEvidence withServices(ServiceInfo detected) {
        return new HostEvidence(ipv6Source, adbConnect, adbPairing, adbLegacy, model, announcedName, adbMisses, services.merge(detected));
    }

    public HostEvidence merge(HostEvidence other) {
        if (other == null) return this;
        // LA FUENTE PERTENECE A LA DIRECCION YA RETENIDA; UN RESCAN QUE NO REEMPLAZA ESA IP TAMPOCO CAMBIA SU PRUEBA.
        Ipv6Source source = ipv6Source == Ipv6Source.NONE ? other.ipv6Source : ipv6Source;
        if (other.android()) return new HostEvidence(source, other.adbConnect, other.adbPairing, other.adbLegacy,
                other.model.isEmpty() ? model : other.model,
                other.announcedName.isEmpty() ? announcedName : other.announcedName, 0, services.merge(other.services));
        if (!android()) return new HostEvidence(source, false, false, false, "", "", 0, services.merge(other.services));
        int misses = adbMisses + 1;
        return misses < MAX_ADB_MISSES
                ? new HostEvidence(source, adbConnect, adbPairing, adbLegacy, model, announcedName, misses, services.merge(other.services))
                : new HostEvidence(source, false, false, false, "", "", MAX_ADB_MISSES, services.merge(other.services));
    }

    public String label() {
        String v6 = switch (ipv6Source) {
            case NONE -> "";
            case ADAPTER -> "IPv6 leída del adaptador local";
            case OBSERVED -> "IPv6 vía NDP";
            case EUI64_ICMP -> "IPv6 EUI-64 validada mediante ICMPv6 + NDP";
            case REMOTE_SNMP -> "IPv6 anunciada por IP-MIB del equipo remoto; no confirma alcance IPv6";
        };
        if (!android()) return v6;
        String android = "Android probable por ADB mDNS" + (model.isEmpty() ? "" : " · " + model);
        return v6.isEmpty() ? android : v6 + " · " + android;
    }

    private static String clean(String value) {
        if (value == null) return "";
        StringBuilder clean = new StringBuilder(Math.min(value.length(), 80));
        for (int i = 0; i < value.length() && clean.length() < 80; i++) {
            char c = value.charAt(i);
            if (!Character.isISOControl(c) && Character.getType(c) != Character.FORMAT) clean.append(c);
        }
        return clean.toString().trim();
    }
}
