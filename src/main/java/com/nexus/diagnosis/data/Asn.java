package com.nexus.diagnosis.data;

/**
 * Sistema autonomo que anuncia un prefijo: numero de AS, nombre del operador, el prefijo mas especifico
 * que lo cubre y el pais registrado. Lo produce Team Cymru; el nombre y el pais pueden faltar si la
 * respuesta no los trae.
 */
public record Asn(int number, String name, String prefix, String country) {
    // ETIQUETA CORTA "AS<n>" PARA LA FRANJA DE IDENTIDAD; VACIA SI NO HAY NUMERO
    public String label() {
        return number > 0 ? "AS" + number : "";
    }
}
