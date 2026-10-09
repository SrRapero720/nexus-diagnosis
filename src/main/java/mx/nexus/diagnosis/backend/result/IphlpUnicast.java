package mx.nexus.diagnosis.backend.result;

// UNA DIRECCION UNICAST CON SU LONGITUD DE PREFIJO ON-LINK, ORIGEN DE PREFIJO/SUFIJO Y ESTADO DAD DE WINDOWS.
public record IphlpUnicast(String ip, int prefix, int dadState, int prefixOrigin, int suffixOrigin) {
    // MEDIO PRINCIPAL CON EL QUE WINDOWS OBTUVO LA DIRECCION IPV6.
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

    // INDICA QUE WINDOWS DETECTÓ OTRA INTERFAZ USANDO LA DIRECCIÓN.
    public boolean duplicate() {
        return dadState == 2;
    }

    // CLASIFICA LA ASIGNACIÓN COMBINANDO EL ORIGEN DE LA RED Y EL DEL IDENTIFICADOR DE INTERFAZ.
    public Assignment assignment() {
        if (prefixOrigin == 1 || suffixOrigin == 1) return Assignment.FIXED;
        if (prefixOrigin == 3 || suffixOrigin == 3) return Assignment.DHCPV6;
        if (prefixOrigin == 4) return Assignment.SLAAC;
        return Assignment.UNKNOWN;
    }

    // EVIDENCIA LEGIBLE DE LOS DOS ORÍGENES QUE WINDOWS REPORTA POR SEPARADO.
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
