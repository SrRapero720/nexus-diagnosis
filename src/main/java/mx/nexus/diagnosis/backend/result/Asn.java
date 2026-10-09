package mx.nexus.diagnosis.backend.result;

// SISTEMA AUTÓNOMO: NÚMERO, OPERADOR, PREFIJO MÁS ESPECÍFICO Y PAÍS REGISTRADO.
// TEAM CYMRU PUEDE DEVOLVER EL NOMBRE O EL PAÍS VACÍOS.
public record Asn(int number, String name, String prefix, String country) {
    // ETIQUETA CORTA "AS<n>" PARA LA FRANJA DE IDENTIDAD; VACIA SI NO HAY NUMERO
    public String label() {
        return number > 0 ? "AS" + number : "";
    }
}
