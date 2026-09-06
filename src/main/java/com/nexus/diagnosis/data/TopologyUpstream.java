package com.nexus.diagnosis.data;

import java.util.Set;

/**
 * Resultado de la cadena ascendente: salida WAN (primer publico), bandera CGNAT, niveles privados, el
 * ASN del primer salto publico (nullable) y los criterios de CGNAT que se cumplieron en la traza.
 */
public record TopologyUpstream(String egress, boolean cgnat, int privateLevels, Asn egressAsn,
                               Set<CgnatCriterion> reasons) {
    /**
     * Criterio de deteccion de CGNAT (RFC 6598): rango compartido 100.64/10, capas de NAT, o AS del primer publico == AS publico.
     */
    public enum CgnatCriterion {SHARED_RANGE, PRIVATE_LAYERS, SAME_ASN}
}
