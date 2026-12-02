package mx.nexus.diagnosis.data;

/**
 * Prefijo de red (CIDR) de cualquier familia: la dirección de red ya enmascarada y su longitud en bits.
 * Una dirección pertenece al prefijo si comparte sus primeros {@code length} bits.
 *
 * @param network dirección de red, siempre con los bits de host a cero y sin zona
 * @param length bits que identifican la red, de 0 a 32 en IPv4 o a 128 en IPv6
 */
public record Prefix(Ip network, int length) implements Anchor {
    /**
     * 192.168.0.0/16: el bloque privado que usan los routers domésticos para la LAN del cliente. Un operador no lo usa
     * en su red de acceso, así que un salto en este bloque pertenece al lado del cliente.
     */
    public static final Prefix HOME = new Prefix(Ip.v4(0xC0A8_0000L), 16);

    /** Valida la longitud y pone en cero los bits de host de la red. */
    public Prefix {
        if (network == null || length < 0 || length > network.bits())
            throw new IllegalArgumentException("Invalid prefix: " + network + "/" + length);
        // LOS BITS DE HOST SE PONEN A CERO: 192.168.1.20/24 DESCRIBE LA RED 192.168.1.0/24
        network = new Ip(network.high() & highMask(network.v6(), length), network.low() & lowMask(network.v6(), length),
                network.v6(), 0);
    }

    /**
     * Interpreta un texto {@code dirección/longitud} con la dirección literal de cualquier familia.
     *
     * @return el prefijo enmascarado, o null si el texto no es un CIDR válido
     */
    public static Prefix parse(String text) {
        if (text == null) return null;
        int slash = text.indexOf('/');
        if (slash < 0 || slash != text.lastIndexOf('/')) return null;
        Ip network = Ip.parse(text.substring(0, slash));
        String bits = text.substring(slash + 1).strip();
        if (network == null || bits.isEmpty() || bits.length() > 3 || !bits.chars().allMatch(c -> c >= '0' && c <= '9')) return null;
        int length = Integer.parseInt(bits);
        return length > network.bits() ? null : new Prefix(network, length);
    }

    /**
     * Longitud equivalente a una máscara de red contigua (255.255.255.0 → 24).
     *
     * @return la longitud, o -1 si la máscara tiene unos después de un cero
     */
    public static int length(Ip mask) {
        if (mask == null) return -1;
        // CUENTA LOS UNOS INICIALES Y COMPRUEBA QUE NO HAYA OTROS UNOS DESPUES DEL PRIMER CERO
        int length = mask.v6() ? Long.numberOfLeadingZeros(~mask.high()) + (mask.high() == -1L ? Long.numberOfLeadingZeros(~mask.low()) : 0)
                : Long.numberOfLeadingZeros(~(mask.low() << 32));
        return new Prefix(mask, length).mask().equals(mask) ? length : -1;
    }

    /** Verdadero si la dirección es de la misma familia y comparte los bits de red. */
    public boolean contains(Ip ip) {
        return ip != null && ip.v6() == network.v6() && (ip.high() & highMask(ip.v6(), length)) == network.high()
                && (ip.low() & lowMask(ip.v6(), length)) == network.low();
    }

    /** Máscara de red como dirección (255.255.255.0 para /24). */
    public Ip mask() {
        return new Ip(highMask(network.v6(), length), lowMask(network.v6(), length), network.v6(), 0);
    }

    /** Última dirección del rango: la difusión dirigida en IPv4. */
    public Ip last() {
        return new Ip(network.high() | ~highMask(network.v6(), length) & (network.v6() ? -1L : 0),
                network.low() | ~lowMask(network.v6(), length) & (network.v6() ? -1L : 0xFFFF_FFFFL), network.v6(), 0);
    }

    /** Texto CIDR canónico {@code red/longitud}. */
    public String text() {
        return network.text() + "/" + length;
    }

    @Override
    public String toString() {
        return text();
    }

    private static long highMask(boolean v6, int length) {
        if (!v6 || length <= 0) return 0;
        return length >= 64 ? -1L : -1L << 64 - length;
    }

    private static long lowMask(boolean v6, int length) {
        if (!v6) return length <= 0 ? 0 : 0xFFFF_FFFFL << 32 - length & 0xFFFF_FFFFL;
        if (length <= 64) return 0;
        return length >= 128 ? -1L : -1L << 128 - length;
    }
}
