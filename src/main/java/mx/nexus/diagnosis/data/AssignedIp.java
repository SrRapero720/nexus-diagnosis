package mx.nexus.diagnosis.data;

/**
 * Dirección unicast asignada a una interfaz del equipo, tal como la reporta Windows.
 *
 * @param ip la dirección asignada
 * @param prefixLength longitud del prefijo on-link: los equipos de esa red se alcanzan sin pasar por un router
 * @param dadState estado de detección de duplicados (NL_DAD_STATE): 1 tentativa, 2 duplicada, 3 obsoleta, 4 preferida
 * @param prefixOrigin quién definió la parte de red (NL_PREFIX_ORIGIN): 1 manual, 3 DHCP, 4 anuncio del router
 * @param suffixOrigin quién definió la parte de host (NL_SUFFIX_ORIGIN): 1 manual, 3 DHCP, 4 MAC, 5 aleatoria
 */
public record AssignedIp(Ip ip, int prefixLength, int dadState, int prefixOrigin, int suffixOrigin) {
    /** Medio con el que el equipo obtuvo la dirección. */
    public enum Origin {
        DHCP, FIXED, SLAAC, TEMPORARY, UNKNOWN
    }

    /** Valida que la dirección exista y que el prefijo quepa en sus bits. */
    public AssignedIp {
        if (ip == null || prefixLength < 0 || prefixLength > ip.bits())
            throw new IllegalArgumentException("Invalid assigned address: " + ip + "/" + prefixLength);
    }

    /**
     * Dirección con su prefijo on-link y sin estado DAD ni origen conocidos (ceros): la forma de una dirección que se
     * pide o se guarda, para que dos descripciones de la misma asignación sean iguales.
     */
    public static AssignedIp of(Ip ip, int prefixLength) {
        return new AssignedIp(ip, prefixLength, 0, 0, 0);
    }

    /**
     * Interpreta {@code dirección/longitud} sin enmascarar la dirección (192.168.1.20/24).
     *
     * @return la asignación sin estado DAD ni origen, o null si el texto no tiene esa forma
     */
    public static AssignedIp parse(String text) {
        int slash = text == null ? -1 : text.lastIndexOf('/');
        Ip ip = slash <= 0 ? null : Ip.parse(text.substring(0, slash));
        String bits = slash <= 0 ? "" : text.substring(slash + 1).strip();
        if (ip == null || bits.isEmpty() || bits.length() > 3 || !bits.chars().allMatch(c -> c >= '0' && c <= '9')) return null;
        int length = Integer.parseInt(bits);
        return length > ip.bits() ? null : of(ip, length);
    }

    /** Texto {@code dirección/longitud} como lo muestra Windows; a diferencia de {@link Prefix} conserva los bits de host. */
    public String text() {
        return ip.text() + "/" + prefixLength;
    }

    /** Verdadero si Windows detectó otra interfaz de la red usando la misma dirección (DAD). */
    public boolean duplicate() {
        return dadState == 2;
    }

    /** Verdadero mientras DAD aún comprueba que nadie más la usa; todavía no sirve como origen. */
    public boolean tentative() {
        return dadState == 1;
    }

    /** Verdadero si superó DAD y es una dirección de origen preferida. */
    public boolean preferred() {
        return dadState == 4;
    }

    /** Red on-link a la que pertenece la dirección. */
    public Prefix network() {
        return new Prefix(ip, prefixLength);
    }

    /** Clasifica la asignación combinando el origen de la red y el del identificador de interfaz. */
    public Origin origin() {
        // SLAAC CON SUFIJO ALEATORIO ES UNA DIRECCION TEMPORAL DE PRIVACIDAD (RFC 8981) QUE ROTA CON EL TIEMPO
        if (ip.v6() && suffixOrigin == 5) return Origin.TEMPORARY;
        if (prefixOrigin == 1 || suffixOrigin == 1) return Origin.FIXED;
        if (prefixOrigin == 3 || suffixOrigin == 3) return Origin.DHCP;
        if (prefixOrigin == 4) return Origin.SLAAC;
        return Origin.UNKNOWN;
    }

    /** Evidencia legible de los dos orígenes que Windows reporta por separado. */
    public String originDetail() {
        String prefix = switch (prefixOrigin) {
            case 1 -> "manual";
            case 2 -> "conocido";
            case 3 -> ip.v6() ? "DHCPv6" : "DHCP";
            case 4 -> "anuncio del router";
            default -> "otro";
        };
        String suffix = switch (suffixOrigin) {
            case 1 -> "manual";
            case 2 -> "conocido";
            case 3 -> ip.v6() ? "DHCPv6" : "DHCP";
            case 4 -> "dirección de enlace";
            case 5 -> "aleatorio/temporal";
            default -> "otro";
        };
        return "Prefijo: " + prefix + " · Sufijo: " + suffix;
    }
}
