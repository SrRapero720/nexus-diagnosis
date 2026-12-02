package mx.nexus.diagnosis.data;

import java.util.Set;

/**
 * Resultado de la cadena ascendente con la salida WAN, la bandera CGNAT, los niveles privados, el ASN del primer salto
 * público y los criterios de CGNAT cumplidos.
 */
public record TopologyUpstream(Ip egress, boolean cgnat, int privateLevels, Asn egressAsn,
                               Set<CgnatCriterion> reasons) {
    /**
     * Criterio de detección de CGNAT (RFC 6598): rango compartido 100.64/10, capas de NAT o AS del primer salto público
     * igual al AS público.
     */
    public enum CgnatCriterion {SHARED_RANGE, PRIVATE_LAYERS, SAME_ASN}
}
