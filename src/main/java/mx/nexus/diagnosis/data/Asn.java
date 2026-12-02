package mx.nexus.diagnosis.data;

/**
 * Sistema autónomo con su número, operador, prefijo más específico y país registrado, cualquiera de los tres últimos puede
 * ser null.
 */
public record Asn(int number, String name, Prefix prefix, String country) {
    /** Devuelve la etiqueta corta "AS<n>" para la franja de identidad, vacía si no hay número. */
    public String label() {
        return number > 0 ? "AS" + number : "";
    }
}
