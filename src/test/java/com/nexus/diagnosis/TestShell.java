package com.nexus.diagnosis;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/**
 * Utilidad SOLO DE PRUEBAS: ejecuta PowerShell como verdad de campo contra la maquina real y devuelve su
 * salida. El codigo principal nunca lanza procesos (invariante); esto vive unicamente en src/test.
 */
public final class TestShell {
    private TestShell() {}

    public static String ps(String command) {
        StringBuilder out = new StringBuilder();
        try {
            Process p = new ProcessBuilder("powershell", "-NoProfile", "-Command", command)
                    .redirectErrorStream(true).start();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) out.append(line).append('\n');
            }
            p.waitFor();
        } catch (Exception e) {
            return "";
        }
        return out.toString();
    }

    // PRIMER ENTERO EN UNA LINEA PROPIA DE LA SALIDA, O -1 SI NO HAY NINGUNO
    public static long firstLong(String s) {
        for (String line: s.split("\\R")) {
            String t = line.trim();
            if (t.matches("\\d+")) return Long.parseLong(t);
        }
        return -1;
    }
}
