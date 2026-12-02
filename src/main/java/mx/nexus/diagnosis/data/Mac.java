package mx.nexus.diagnosis.data;

import java.util.HexFormat;

/**
 * Dirección física Ethernet/Wi-Fi de 48 bits (MAC o BSSID). {@link #text()} es la forma canónica AA:BB:CC:DD:EE:FF.
 *
 * @param value los 48 bits de la dirección en orden de red
 */
public record Mac(long value) implements Comparable<Mac> {
    private static final HexFormat TEXT = HexFormat.ofDelimiter(":").withUpperCase();

    /** Valida que la dirección quepa en 48 bits. */
    public Mac {
        if (value >>> 48 != 0) throw new IllegalArgumentException("A MAC address has 48 bits");
    }

    /**
     * Interpreta AA:BB:CC:DD:EE:FF, AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff (Cisco) o 12 dígitos hexadecimales seguidos.
     *
     * @return la dirección, o null si el texto no tiene ninguno de esos formatos
     */
    public static Mac parse(String text) {
        if (text == null) return null;
        String value = text.strip();
        int length = value.length();
        // CADA FORMATO TIENE SUS SEPARADORES EN POSICIONES FIJAS; SE QUITAN Y QUEDAN 12 DIGITOS HEX
        char separator = length == 17 ? value.charAt(2) : length == 14 ? '.' : 0;
        if (length != 12 && (separator != ':' && separator != '-' && separator != '.')) return null;
        StringBuilder digits = new StringBuilder(12);
        for (int i = 0; i < length; i++) {
            char c = value.charAt(i);
            boolean slot = separator == '.' ? i == 4 || i == 9 : separator != 0 && i % 3 == 2;
            if (slot != (c == separator)) return null;
            if (slot) continue;
            if (Character.digit(c, 16) < 0 || c > 127) return null;
            digits.append(c);
        }
        return digits.length() == 12 ? new Mac(Long.parseLong(digits.toString(), 16)) : null;
    }

    /** Dirección a partir de exactamente 6 bytes; null con cualquier otra longitud. */
    public static Mac of(byte[] bytes) {
        if (bytes == null || bytes.length != 6) return null;
        long value = 0;
        for (byte octet: bytes) value = value << 8 | octet & 0xFF;
        return new Mac(value);
    }

    /** Los 6 bytes en orden de red. */
    public byte[] bytes() {
        byte[] out = new byte[6];
        for (int i = 0; i < 6; i++) out[i] = (byte) (value >>> 40 - i * 8);
        return out;
    }

    /**
     * Verdadero si identifica a un único equipo: no es cero, ni difusión, ni multidifusión.
     * Una MAC así es la única válida como vecino, origen o destino de Wake-on-LAN.
     */
    public boolean unicast() {
        // EL BIT MENOS SIGNIFICATIVO DEL PRIMER OCTETO (I/G) MARCA GRUPO: MULTICAST Y FF:FF:FF:FF:FF:FF LO TIENEN
        return value != 0 && (value >>> 40 & 1) == 0;
    }

    /** Identificador del fabricante (OUI): los 24 bits altos que asigna el IEEE. */
    public int oui() {
        return (int) (value >>> 24);
    }

    /**
     * Identificador de interfaz EUI-64 modificado que SLAAC deriva de esta MAC (RFC 4291): inserta FF:FE en medio
     * e invierte el bit universal/local; son los 64 bits bajos de una IPv6 autoconfigurada con ella.
     */
    public long eui64() {
        long upper = value >>> 24 ^ 0x02_0000L, lower = value & 0xFF_FFFFL;
        return upper << 40 | 0xFF_FEL << 24 | lower;
    }

    /** Texto canónico en mayúsculas separado por dos puntos. */
    public String text() {
        return TEXT.formatHex(bytes());
    }

    @Override
    public String toString() {
        return text();
    }

    /** Orden numérico, igual al alfabético de su texto canónico. */
    @Override
    public int compareTo(Mac other) {
        return Long.compare(value, other.value);
    }
}
