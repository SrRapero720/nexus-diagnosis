package mx.nexus.diagnosis.data;

import java.util.ArrayList;
import java.util.List;

/**
 * Evidencia estructurada de un equipo: de dónde salió su IPv6 global, qué anuncios de móvil se vieron en el enlace
 * (ADB, Quick Share y Continuity de Apple por mDNS) y los servicios que respondieron.
 *
 * @param ipv6Source origen de la IPv6 global
 * @param adbConnect anunció {@code _adb-tls-connect}
 * @param adbPairing anunció {@code _adb-tls-pairing}
 * @param adbLegacy anunció el ADB heredado por TCP
 * @param quickShare anunció Quick Share (Nearby Share)
 * @param apple anunció Continuity (companion-link, rdlink, mobdev2, AirDrop)
 * @param form formato declarado por Quick Share o deducido del modelo Apple
 * @param model modelo anunciado (ADB, Quick Share o {@code _device-info})
 * @param announcedName nombre visible anunciado por el propio móvil
 * @param misses rondas seguidas sin volver a ver el anuncio
 * @param services identidad y portales observados por servicio
 */
public record HostEvidence(Ipv6Source ipv6Source, boolean adbConnect, boolean adbPairing, boolean adbLegacy,
                           boolean quickShare, boolean apple, Form form, String model, String announcedName, int misses,
                           ServiceInfo services) {
    private static final int MAX_MISSES = 3;
    public static final HostEvidence NONE = new HostEvidence(Ipv6Source.NONE, false, false, false, false, false, Form.UNKNOWN,
            "", "", 0, ServiceInfo.NONE);

    public HostEvidence {
        ipv6Source = ipv6Source == null ? Ipv6Source.NONE : ipv6Source;
        form = form == null ? Form.UNKNOWN : form;
        model = clean(model);
        announcedName = clean(announcedName);
        misses = Math.max(0, Math.min(MAX_MISSES, misses));
        services = services == null ? ServiceInfo.NONE : services;
    }

    public enum Ipv6Source {
        NONE, ADAPTER, OBSERVED, EUI64_ICMP, REMOTE_SNMP
    }

    /** Formato físico del equipo que anuncia un móvil: el de Quick Share o el deducido del modelo Apple. */
    public enum Form { UNKNOWN, PHONE, TABLET, LAPTOP }

    /** Verdadero si anunció cualquier servicio ADB. */
    public boolean adb() {
        return adbConnect || adbPairing || adbLegacy;
    }

    /** Android probable: ADB, o Quick Share desde un teléfono o tableta (un portátil con Quick Share no es Android). */
    public boolean android() {
        return adb() || quickShare && form != Form.LAPTOP;
    }

    /** Verdadero si algún anuncio de móvil identifica al equipo (ADB, Quick Share o Continuity). */
    public boolean mobile() {
        return adb() || quickShare || apple;
    }

    public HostEvidence withIpv6(Ipv6Source source) {
        return new HostEvidence(source, adbConnect, adbPairing, adbLegacy, quickShare, apple, form, model, announcedName, misses, services);
    }

    public HostEvidence withMobile(boolean connect, boolean pairing, boolean legacy, boolean share, boolean continuity,
                                   Form detectedForm, String detectedModel, String detectedName) {
        return new HostEvidence(ipv6Source, connect, pairing, legacy, share, continuity, detectedForm, detectedModel, detectedName, 0, services);
    }

    public HostEvidence withServices(ServiceInfo detected) {
        return new HostEvidence(ipv6Source, adbConnect, adbPairing, adbLegacy, quickShare, apple, form, model, announcedName, misses,
                services.merge(detected));
    }

    public HostEvidence merge(HostEvidence other) {
        if (other == null) return this;
        // LA FUENTE PERTENECE A LA DIRECCION YA RETENIDA; UN RESCAN QUE NO REEMPLAZA ESA IP TAMPOCO CAMBIA SU PRUEBA.
        Ipv6Source source = ipv6Source == Ipv6Source.NONE ? other.ipv6Source : ipv6Source;
        ServiceInfo merged = services.merge(other.services);
        if (other.mobile()) return new HostEvidence(source, other.adbConnect, other.adbPairing, other.adbLegacy, other.quickShare,
                other.apple, other.form == Form.UNKNOWN ? form : other.form, other.model.isEmpty() ? model : other.model,
                other.announcedName.isEmpty() ? announcedName : other.announcedName, 0, merged);
        if (!mobile()) return new HostEvidence(source, false, false, false, false, false, Form.UNKNOWN, "", "", 0, merged);
        // UN ANUNCIO INTERMITENTE (QUICK SHARE SOLO MIENTRAS ES VISIBLE) SOBREVIVE UNAS RONDAS ANTES DE OLVIDARSE
        int absent = misses + 1;
        return absent < MAX_MISSES
                ? new HostEvidence(source, adbConnect, adbPairing, adbLegacy, quickShare, apple, form, model, announcedName, absent, merged)
                : new HostEvidence(source, false, false, false, false, false, Form.UNKNOWN, "", "", MAX_MISSES, merged);
    }

    /** Texto breve de la evidencia para la tabla y el reporte. */
    public String label() {
        String v6 = switch (ipv6Source) {
            case NONE -> "";
            case ADAPTER -> "IPv6 leída del adaptador local";
            case OBSERVED -> "IPv6 vía NDP";
            case EUI64_ICMP -> "IPv6 EUI-64 validada mediante ICMPv6 + NDP";
            case REMOTE_SNMP -> "IPv6 anunciada por IP-MIB del equipo remoto; no confirma alcance IPv6";
        };
        if (!mobile()) return v6;
        // QUICK SHARE LLAMA "LAPTOP" A CUALQUIER PC: NO SE AFIRMA MAS QUE "EQUIPO"
        String mobile = (android() ? "Android" : apple ? "Apple" : "Equipo") + " probable por " + String.join(" + ", sources())
                + " (mDNS)" + (model.isEmpty() ? "" : " · " + model);
        return v6.isEmpty() ? mobile : v6 + " · " + mobile;
    }

    /** Anuncios de móvil observados, en orden fijo: ADB, Quick Share y Continuity. */
    public List<String> sources() {
        List<String> out = new ArrayList<>(3);
        if (adb()) out.add("ADB");
        if (quickShare) out.add("Quick Share");
        if (apple) out.add("Continuity");
        return out;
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
