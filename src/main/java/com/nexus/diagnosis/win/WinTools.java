package com.nexus.diagnosis.win;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT_UNALIGNED;

/**
 * Marshalling de cadenas nativas de Win32 compartido por los bindings FFM del proyecto: construye un
 * {@code LPCWSTR} UTF-16 desde un {@code String} Java y lee de vuelta las cadenas anchas ({@code LPWSTR}) y
 * ANSI ({@code PCHAR}) que devuelven las APIs. Las lecturas acotan defensivamente el barrido y usan acceso
 * desalineado, seguro sea cual sea la alineacion del puntero nativo. Se movera al paquete {@code .win}.
 */
@SuppressWarnings("restricted")
public final class WinTools {
    // TOPE DE BYTES REINTERPRETADOS Y DE CARACTERES BARRIDOS EN UNA CADENA ANCHA
    private static final long WIDE_BYTES = 1024, WIDE_CHARS = 512;
    // TOPE PARA UNA CADENA ANSI (AdapterName = GUID CON LLAVES, MUY POR DEBAJO DE 128)
    private static final long ANSI_BYTES = 128;

    private WinTools() {}

    // CADENA UTF-16 NULL-TERMINADA NATIVA A PARTIR DE UN String JAVA (PARA LPCWSTR DE ENTRADA)
    public static MemorySegment wide(Arena ar, String s) {
        MemorySegment seg = ar.allocate((s.length() + 1L) * 2);
        for (int i = 0; i < s.length(); i++) seg.set(JAVA_SHORT, (long) i * 2, (short) s.charAt(i));
        seg.set(JAVA_SHORT, (long) s.length() * 2, (short) 0);
        return seg;
    }

    // CADENA UTF-16 NULL-TERMINADA APUNTADA POR ptr (LPWSTR), ACOTADA DEFENSIVAMENTE
    public static String wstr(MemorySegment ptr) {
        if (ptr == null || ptr.address() == 0) return "";
        MemorySegment s = ptr.reinterpret(WIDE_BYTES);
        StringBuilder b = new StringBuilder(64);
        for (long i = 0; i < WIDE_CHARS; i++) {
            char c = (char) (s.get(JAVA_SHORT_UNALIGNED, i * 2) & 0xFFFF);
            if (c == 0) break;
            b.append(c);
        }
        return b.toString();
    }

    // IGUAL QUE wstr(MemorySegment) A PARTIR DE UNA DIRECCION CRUDA (PWCHAR DEVUELTA POR VALOR)
    public static String wstr(long ptr) {
        return wstr(MemorySegment.ofAddress(ptr));
    }

    // CADENA ANSI NULL-TERMINADA APUNTADA POR ptr (PCHAR); AdapterName ES EL GUID CON LLAVES QUE validGuid EXIGE
    public static String astr(long ptr) {
        if (ptr == 0) return "";
        MemorySegment s = MemorySegment.ofAddress(ptr).reinterpret(ANSI_BYTES);
        StringBuilder b = new StringBuilder(40);
        for (long i = 0; i < ANSI_BYTES; i++) {
            int c = s.get(JAVA_BYTE, i) & 0xFF;
            if (c == 0) break;
            b.append((char) c);
        }
        return b.toString();
    }
}
