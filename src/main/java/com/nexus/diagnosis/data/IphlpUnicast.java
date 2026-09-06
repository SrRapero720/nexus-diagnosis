package com.nexus.diagnosis.data;

/**
 * Una direccion unicast con su longitud de prefijo on-link, origen de prefijo/sufijo y estado DAD de Windows.
 */
public record IphlpUnicast(String ip, int prefix, int dadState, int prefixOrigin, int suffixOrigin) {
    /**
     * Medio principal con el que Windows obtuvo la direccion IPv6.
     */
    public enum Assignment {
        SLAAC("SLAAC"), DHCPV6("DHCPv6"), FIXED("FIJA"), UNKNOWN("");

        private final String label;

        Assignment(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /**
     * Indica que Windows detectó otra interfaz usando la dirección.
     */
    public boolean duplicate() {
        return dadState == 2;
    }

    /**
     * Clasifica la asignación combinando el origen de la red y el del identificador de interfaz.
     */
    public Assignment assignment() {
        if (prefixOrigin == 1 || suffixOrigin == 1) return Assignment.FIXED;
        if (prefixOrigin == 3 || suffixOrigin == 3) return Assignment.DHCPV6;
        if (prefixOrigin == 4) return Assignment.SLAAC;
        return Assignment.UNKNOWN;
    }

    /**
     * Evidencia legible de los dos orígenes que Windows reporta por separado.
     */
    public String assignmentDetail() {
        return "Prefijo: " + prefixOriginText(prefixOrigin) + " · Sufijo: " + suffixOriginText(suffixOrigin);
    }

    private static String prefixOriginText(int origin) {
        return switch (origin) {
            case 1 -> "manual";
            case 2 -> "conocido";
            case 3 -> "DHCPv6";
            case 4 -> "anuncio del router";
            default -> "otro";
        };
    }

    private static String suffixOriginText(int origin) {
        return switch (origin) {
            case 1 -> "manual";
            case 2 -> "conocido";
            case 3 -> "DHCPv6";
            case 4 -> "dirección de enlace";
            case 5 -> "aleatorio/temporal";
            default -> "otro";
        };
    }
}
