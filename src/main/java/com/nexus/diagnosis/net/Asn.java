package com.nexus.diagnosis.net;

/**
 * Sistema autonomo que anuncia un prefijo: numero de AS, nombre del operador, el prefijo mas especifico
 * que lo cubre y el pais registrado. El nombre y el pais pueden faltar segun la fuente (MMDB solo trae
 * numero y organizacion; Team Cymru trae los cuatro).
 */
public record Asn(int number, String name, String prefix, String country) {
    // ETIQUETA CORTA "AS<n>" PARA LA FRANJA DE IDENTIDAD; VACIA SI NO HAY NUMERO
    public String label() {
        return number > 0 ? "AS" + number : "";
    }
}
