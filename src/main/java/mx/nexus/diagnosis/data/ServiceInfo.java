package mx.nexus.diagnosis.data;

import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Identidad anunciada, portales y señales observados al consultar un equipo. La ausencia de respuesta no borra
 * una identificación anterior.
 *
 * @param name nombre anunciado
 * @param hostname host anunciado
 * @param model modelo anunciado
 * @param vendor fabricante anunciado
 * @param printer un protocolo de impresión confirmó que es una impresora
 * @param portals portales web abiertos
 * @param source orígenes unidos por "+" (SNMP, mDNS, TLS, IPP, HTTP, TCP, NBNS)
 * @param signals servicios abiertos o anunciados ante la sonda por equipo
 */
public record ServiceInfo(String name, String hostname, String model, String vendor, boolean printer,
                          List<String> portals, String source, Set<HostEvidence.Signal> signals) {
    // CONTROLES Y FORMATO (BIDI, INVISIBLES) POR PUNTO DE CODIGO, COMPILADO UNA VEZ: CADA RONDA CREA MUCHAS IDENTIDADES
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cntrl}\\p{Cf}]");
    public static final ServiceInfo NONE = new ServiceInfo("", "", "", "", false, List.of(), "");
    /** Limpia los textos y copia defensivamente los portales y las señales. */
    public ServiceInfo {
        name = clean(name);
        hostname = clean(hostname);
        model = clean(model);
        vendor = clean(vendor);
        source = clean(source);
        portals = portals == null ? List.of() : List.copyOf(portals);
        signals = signals == null || signals.isEmpty() ? Set.of() : Collections.unmodifiableSet(EnumSet.copyOf(signals));
    }

    /** Identidad sin señales de servicio: la que entregan SNMP, mDNS, IPP, TLS y el título web. */
    public ServiceInfo(String name, String hostname, String model, String vendor, boolean printer, List<String> portals, String source) {
        this(name, hostname, model, vendor, printer, portals, source, Set.of());
    }

    /**
     * Combina la identidad nueva sobre esta, acumulando fuentes y señales y conservando los campos que la nueva deja en
     * blanco.
     */
    public ServiceInfo merge(ServiceInfo next) {
        if (next == null || next == this || next.equals(NONE)) return this;
        Set<String> sources = new LinkedHashSet<>(Arrays.asList(source.split("\\+")));
        sources.addAll(Arrays.asList(next.source.split("\\+")));
        sources.remove("");
        // LAS SEÑALES SE ACUMULAN COMO printer: UNA SONDA QUE PIERDE UNA RESPUESTA NO BORRA UN SERVICIO YA VISTO
        Set<HostEvidence.Signal> all = EnumSet.noneOf(HostEvidence.Signal.class);
        all.addAll(signals);
        all.addAll(next.signals);
        return new ServiceInfo(next.name.isBlank() ? name : next.name, next.hostname.isBlank() ? hostname : next.hostname,
                next.model.isBlank() ? model : next.model, next.vendor.isBlank() ? vendor : next.vendor,
                printer || next.printer, next.portals.isEmpty() ? portals : next.portals, String.join("+", sources), all);
    }

    private static String clean(String value) {
        if (value == null) return "";
        String cleaned = CONTROL.matcher(value).replaceAll(" ").strip();
        return cleaned.substring(0, Math.min(160, cleaned.length()));
    }
}
