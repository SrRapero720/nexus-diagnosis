package mx.nexus.diagnosis.support;

/** Conversión hexadecimal compartida por las capas de cifrado y de tramas. */
public final class Hex {
    private static final char[] DIGITS = "0123456789abcdef".toCharArray();

    private Hex() {}

    /** Convierte bytes a hexadecimal en minúsculas, vacío si la entrada es null. */
    public static String hex(byte[] b) {
        if (b == null) return "";
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x: b) s.append(DIGITS[(x >> 4) & 0xF]).append(DIGITS[x & 0xF]);
        return s.toString();
    }

    /** Convierte hexadecimal a bytes, null si es null, de longitud impar o con un carácter no hexadecimal. Nunca lanza. */
    public static byte[] unhex(String s) {
        if (s == null || (s.length() & 1) != 0) return null;
        int n = s.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            int hi = Character.digit(s.charAt(i * 2), 16), lo = Character.digit(s.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
