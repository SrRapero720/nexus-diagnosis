package mx.nexus.diagnosis.data;

/**
 * Punto de acceso móvil de Windows: si se puede usar, su estado, clientes conectados y máximos, y el SSID configurado.
 * Sin disponibilidad, reason explica el motivo. La contraseña nunca se expone.
 */
public record HotspotState(boolean available, Status status, int clients, int maxClients, String ssid, String reason) {
    /** Estado TetheringOperationalState del punto de acceso. */
    public enum Status {UNKNOWN, ON, OFF, IN_TRANSITION}

    /** Normaliza el estado, el SSID y el motivo nulos. */
    public HotspotState {
        status = status == null ? Status.UNKNOWN : status;
        ssid = ssid == null ? "" : ssid;
        reason = reason == null ? "" : reason;
    }

    /** Estado correspondiente al valor nativo de TetheringOperationalState. */
    public static Status status(int code) {
        return code >= 0 && code < Status.values().length ? Status.values()[code] : Status.UNKNOWN;
    }
}
