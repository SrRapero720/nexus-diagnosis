package com.nexus.diagnosis.data;

/**
 * Una direccion unicast con su longitud de prefijo on-link y el estado DAD de Windows.
 */
public record IphlpUnicast(String ip, int prefix, int dadState) {
    /** Indica que Windows detectó otra interfaz usando la dirección. */
    public boolean duplicate() {
        return dadState == 2;
    }
}
