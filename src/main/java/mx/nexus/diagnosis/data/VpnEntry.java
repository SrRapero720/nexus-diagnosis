package mx.nexus.diagnosis.data;

/**
 * Entrada de la agenda RAS de Windows: nombre, archivo de agenda, si es de todos los usuarios, tipo, protocolo, servidor,
 * dispositivo WAN Miniport, si usa clave precompartida y su estado de conexión.
 */
public record VpnEntry(String name, String phonebook, boolean allUsers, Kind kind, Protocol protocol, String server,
                       String device, boolean presharedKey, Status status) {
    /** Tipo de entrada según RASENTRY.dwType. */
    public enum Kind {VPN, BROADBAND, DIAL_UP, OTHER}

    /** Protocolo de túnel principal según RASENTRY.dwVpnStrategy. */
    public enum Protocol {AUTOMATIC, PPTP, L2TP, SSTP, IKEV2, OTHER}

    /** Estado de la conexión RAS de la entrada. */
    public enum Status {DISCONNECTED, CONNECTING, CONNECTED}
}
