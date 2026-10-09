package mx.nexus.diagnosis.backend.result;

import java.util.List;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

// IDENTIDAD ANUNCIADA Y PORTALES OBSERVADOS; LA AUSENCIA DE RESPUESTA NO BORRA UNA IDENTIFICACION ANTERIOR.
public record ServiceInfo(String name, String hostname, String model, String vendor, boolean printer,
                          List<String> portals, String source) {
    public static final ServiceInfo NONE = new ServiceInfo("", "", "", "", false, List.of(), "");
    public ServiceInfo {
        name = clean(name);
        hostname = clean(hostname);
        model = clean(model);
        vendor = clean(vendor);
        source = clean(source);
        portals = portals == null ? List.of() : List.copyOf(portals);
    }

    public ServiceInfo merge(ServiceInfo next) {
        if (next == null || next.equals(NONE)) return this;
        Set<String> sources = new LinkedHashSet<>(Arrays.asList(source.split("\\+")));
        sources.addAll(Arrays.asList(next.source.split("\\+")));
        sources.remove("");
        return new ServiceInfo(next.name.isBlank() ? name : next.name, next.hostname.isBlank() ? hostname : next.hostname,
                next.model.isBlank() ? model : next.model, next.vendor.isBlank() ? vendor : next.vendor,
                printer || next.printer, next.portals.isEmpty() ? portals : next.portals, String.join("+", sources));
    }

    private static String clean(String value) {
        if (value == null) return "";
        String cleaned = value.replaceAll("[\\p{Cntrl}\\p{Cf}]", " ").strip();
        return cleaned.substring(0, Math.min(160, cleaned.length()));
    }
}
