package mx.nexus.diagnosis.data;

// SISTEMA AUTÓNOMO: NÚMERO, OPERADOR, PREFIJO MÁS ESPECÍFICO Y PAÍS REGISTRADO.
// TEAM CYMRU PUEDE DEVOLVER EL NOMBRE, EL PREFIJO O EL PAÍS VACÍOS (null).
public record Asn(int number, String name, Prefix prefix, String country) {
    // ETIQUETA CORTA "AS<n>" PARA LA FRANJA DE IDENTIDAD; VACIA SI NO HAY NUMERO
    public String label() {
        return number > 0 ? "AS" + number : "";
    }
}
