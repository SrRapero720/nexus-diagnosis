package mx.nexus.diagnosis.data;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Evidencia estructurada de un equipo: de dónde salió su IPv6 global, qué anuncios de móvil se vieron en el enlace
 * (ADB, Quick Share y Continuity de Apple por mDNS), qué otros servicios anunció (mDNS y SSDP) y los servicios que
 * respondieron a la sonda por equipo.
 *
 * @param ipv6Source origen de la IPv6 global
 * @param adbConnect anunció {@code _adb-tls-connect}
 * @param adbPairing anunció {@code _adb-tls-pairing}
 * @param adbLegacy anunció el ADB heredado por TCP
 * @param quickShare anunció Quick Share (Nearby Share)
 * @param apple anunció Continuity (companion-link, rdlink, mobdev2, AirDrop)
 * @param signals servicios anunciados en el enlace (mDNS y SSDP)
 * @param form formato declarado por Quick Share o deducido del modelo Apple
 * @param model modelo anunciado (ADB, Quick Share, {@code _device-info}, Cast, AirPlay o UPnP)
 * @param announcedName nombre visible anunciado por el propio equipo
 * @param misses rondas seguidas sin volver a ver el anuncio
 * @param services identidad, portales y señales observados por servicio
 * @param chosen el tipo publicado lo eligió el usuario
 */
public record HostEvidence(Ipv6Source ipv6Source, boolean adbConnect, boolean adbPairing, boolean adbLegacy,
                           boolean quickShare, boolean apple, Set<Signal> signals, Form form, String model,
                           String announcedName, int misses, ServiceInfo services, boolean chosen) {
    private static final int MAX_MISSES = 3, MAX_LISTED = 5;
    public static final HostEvidence NONE = new HostEvidence(Ipv6Source.NONE, false, false, false, false, false, Set.of(),
            Form.UNKNOWN, "", "", 0, ServiceInfo.NONE, false);

    /** Normaliza los valores nulos, limpia los textos y acota los fallos consecutivos. */
    public HostEvidence {
        ipv6Source = ipv6Source == null ? Ipv6Source.NONE : ipv6Source;
        signals = signals == null || signals.isEmpty() ? Set.of() : Collections.unmodifiableSet(EnumSet.copyOf(signals));
        form = form == null ? Form.UNKNOWN : form;
        model = clean(model);
        announcedName = clean(announcedName);
        misses = Math.max(0, Math.min(MAX_MISSES, misses));
        services = services == null ? ServiceInfo.NONE : services;
    }

    /** Origen de la dirección IPv6 del equipo. */
    public enum Ipv6Source {
        NONE, ADAPTER, OBSERVED, EUI64_ICMP, REMOTE_SNMP
    }

    /** Formato físico del equipo que anuncia un móvil: el de Quick Share o el deducido del modelo Apple. */
    public enum Form { UNKNOWN, PHONE, TABLET, LAPTOP }

    /** Servicio observado en un equipo: anunciado por mDNS o SSDP, o abierto ante la sonda por equipo. */
    public enum Signal {
        CAST("Google Cast"), AIRPLAY("AirPlay"), RAOP("AirPlay audio"), ANDROID_TV("Android TV"), SPOTIFY("Spotify Connect"),
        SONOS("Sonos"), AMAZON("Amazon"), HOMEKIT("HomeKit"), HOMEKIT_CAMERA("Cámara HomeKit"), GAMESTREAM("GameStream"),
        IPP("IPP"), LPD("LPD"), RAW("RAW 9100"), ESCL("eSCL"), SCANNER("Escáner"), SMB("SMB"), AFP("AFP"), RDP("RDP"),
        WORKSTATION("Workstation"), SSH("SSH"), HTTP("HTTP"), NETBIOS("NetBIOS"), IOS("iOS"),
        UPNP_GATEWAY("UPnP IGD"), WPS("WPS"), MEDIA_RENDERER("DLNA"), MEDIA_SERVER("Servidor DLNA"), DIAL("DIAL"),
        ROKU("Roku"), TV_REMOTE("Control de TV");

        private final String label;

        Signal(String label) { this.label = label; }

        /** Devuelve el nombre breve del servicio para la tabla y el reporte. */
        public String label() { return this.label; }
    }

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

    /** Verdadero si el equipo anunció algo en el enlace: un servicio de móvil o cualquier otro servicio. */
    public boolean announced() {
        return mobile() || !signals.isEmpty();
    }

    /** Devuelve las señales del enlace y las de la sonda por equipo, sin repetir. */
    public Set<Signal> observed() {
        if (services.signals().isEmpty()) return signals;
        if (signals.isEmpty()) return services.signals();
        Set<Signal> all = EnumSet.copyOf(signals);
        all.addAll(services.signals());
        return all;
    }

    /** Devuelve la evidencia con esa fuente de dirección IPv6. */
    public HostEvidence withIpv6(Ipv6Source source) {
        return new HostEvidence(source, adbConnect, adbPairing, adbLegacy, quickShare, apple, signals, form, model, announcedName,
                misses, services, chosen);
    }

    /** Devuelve la evidencia con las banderas y el modelo de móvil anunciados, y los fallos en cero. */
    public HostEvidence withMobile(boolean connect, boolean pairing, boolean legacy, boolean share, boolean continuity,
                                   Form detectedForm, String detectedModel, String detectedName) {
        return new HostEvidence(ipv6Source, connect, pairing, legacy, share, continuity, signals, detectedForm, detectedModel,
                detectedName, 0, services, chosen);
    }

    /** Devuelve la evidencia con estas señales del enlace sumadas a las ya vistas en la misma ronda. */
    public HostEvidence withSignals(Set<Signal> detected) {
        if (detected == null || detected.isEmpty() || signals.containsAll(detected)) return this;
        Set<Signal> all = signals.isEmpty() ? EnumSet.copyOf(detected) : EnumSet.copyOf(signals);
        all.addAll(detected);
        return new HostEvidence(ipv6Source, adbConnect, adbPairing, adbLegacy, quickShare, apple, all, form, model, announcedName,
                0, services, chosen);
    }

    /** Devuelve la evidencia con los servicios detectados sumados a los ya conocidos. */
    public HostEvidence withServices(ServiceInfo detected) {
        return new HostEvidence(ipv6Source, adbConnect, adbPairing, adbLegacy, quickShare, apple, signals, form, model, announcedName,
                misses, services.merge(detected), chosen);
    }

    /** Devuelve la evidencia marcada como tipo elegido por el usuario. */
    public HostEvidence withChosen() {
        return chosen ? this : new HostEvidence(ipv6Source, adbConnect, adbPairing, adbLegacy, quickShare, apple, signals, form, model,
                announcedName, misses, services, true);
    }

    /** Combina la evidencia nueva sobre esta, acumulando señales y conservando el último anuncio de móvil. */
    public HostEvidence merge(HostEvidence other) {
        if (other == null) return this;
        // LA FUENTE PERTENECE A LA DIRECCION YA RETENIDA; UN RESCAN QUE NO REEMPLAZA ESA IP TAMPOCO CAMBIA SU PRUEBA.
        Ipv6Source source = ipv6Source == Ipv6Source.NONE ? other.ipv6Source : ipv6Source;
        ServiceInfo merged = services.merge(other.services);
        // LAS BANDERAS DE MOVIL LAS FIJA EL ULTIMO ANUNCIO Y LAS SEÑALES SE ACUMULAN PORQUE UNA RONDA PUEDE PERDER UNA RESPUESTA
        if (other.announced()) {
            Set<Signal> all = EnumSet.noneOf(Signal.class);
            all.addAll(signals);
            all.addAll(other.signals);
            return new HostEvidence(source, other.adbConnect, other.adbPairing, other.adbLegacy, other.quickShare, other.apple, all,
                    other.form == Form.UNKNOWN ? form : other.form, other.model.isEmpty() ? model : other.model,
                    other.announcedName.isEmpty() ? announcedName : other.announcedName, 0, merged, chosen);
        }
        if (!announced()) return new HostEvidence(source, false, false, false, false, false, Set.of(), Form.UNKNOWN, "", "", 0,
                merged, chosen);
        // UN ANUNCIO INTERMITENTE (QUICK SHARE SOLO MIENTRAS ES VISIBLE) SOBREVIVE UNAS RONDAS ANTES DE OLVIDARSE
        int absent = misses + 1;
        return absent < MAX_MISSES
                ? new HostEvidence(source, adbConnect, adbPairing, adbLegacy, quickShare, apple, signals, form, model, announcedName,
                        absent, merged, chosen)
                : new HostEvidence(source, false, false, false, false, false, Set.of(), Form.UNKNOWN, "", "", MAX_MISSES, merged, chosen);
    }

    /** Texto breve de la evidencia para la tabla y el reporte. */
    public String label() {
        List<String> parts = new ArrayList<>(4);
        if (chosen) parts.add("Tipo elegido por el usuario");
        String v6 = switch (ipv6Source) {
            case NONE -> "";
            case ADAPTER -> "IPv6 leída del adaptador local";
            case OBSERVED -> "IPv6 vía NDP";
            case EUI64_ICMP -> "IPv6 EUI-64 validada mediante ICMPv6 + NDP";
            case REMOTE_SNMP -> "IPv6 anunciada por IP-MIB del equipo remoto; no confirma alcance IPv6";
        };
        if (!v6.isEmpty()) parts.add(v6);
        // QUICK SHARE LLAMA "LAPTOP" A CUALQUIER PC: NO SE AFIRMA MAS QUE "EQUIPO"
        if (mobile()) {
            List<String> platform = sources().subList(0, (adb() ? 1 : 0) + (quickShare ? 1 : 0) + (apple ? 1 : 0));
            parts.add((android() ? "Android" : apple ? "Apple" : "Equipo") + " probable por " + String.join(" + ", platform)
                    + " (mDNS)" + (model.isEmpty() ? "" : " · " + model));
        }
        Set<String> services = new LinkedHashSet<>();
        for (Signal signal: observed()) if (services.size() < MAX_LISTED) services.add(signal.label());
        if (!services.isEmpty()) parts.add("Servicios: " + String.join(" + ", services));
        return String.join(" · ", parts);
    }

    /** Fuentes observadas en orden fijo: ADB, Quick Share, Continuity y luego cada servicio anunciado o abierto. */
    public List<String> sources() {
        List<String> out = new ArrayList<>(3 + signals.size());
        if (adb()) out.add("ADB");
        if (quickShare) out.add("Quick Share");
        if (apple) out.add("Continuity");
        for (Signal signal: observed()) if (!out.contains(signal.label())) out.add(signal.label());
        return out;
    }

    // POR PUNTO DE CODIGO: LAS ETIQUETAS INVISIBLES (U+E0000) SON PARES SUSTITUTOS QUE UN RECORRIDO POR char NO VE
    private static String clean(String value) {
        if (value == null) return "";
        StringBuilder clean = new StringBuilder(Math.min(value.length(), 80));
        for (int i = 0; i < value.length(); ) {
            int code = value.codePointAt(i);
            i += Character.charCount(code);
            if (Character.isISOControl(code) || Character.getType(code) == Character.FORMAT) continue;
            if (clean.length() + Character.charCount(code) > 80) break;
            clean.appendCodePoint(code);
        }
        return clean.toString().trim();
    }
}
