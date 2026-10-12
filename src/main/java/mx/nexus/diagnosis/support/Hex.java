package mx.nexus.diagnosis.support;

// CONVERSION HEXADECIMAL COMPARTIDA POR LAS CAPAS CRIPTO Y DE TRAMAS DEL PROYECTO.
public final class Hex {
    private static final char[] DIGITS = "0123456789abcdef".toCharArray();

    private Hex() {}

    // BYTES A HEX EN MINUSCULAS; "" SI LA ENTRADA ES null
    public static String hex(byte[] b) {
        if (b == null) return "";
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x: b) s.append(DIGITS[(x >> 4) & 0xF]).append(DIGITS[x & 0xF]);
        return s.toString();
    }

    // HEX A BYTES; null SI ES null, DE LONGITUD IMPAR O CON UN CARACTER NO HEXADECIMAL (NUNCA LANZA)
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
