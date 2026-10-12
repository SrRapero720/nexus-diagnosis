package mx.nexus.diagnosis.data;

import java.util.Set;

// RESULTADO DE LA CADENA ASCENDENTE: SALIDA WAN (PRIMER SALTO NO INTERNO; NULL SI NO SE VIO), BANDERA CGNAT,
// NIVELES PRIVADOS, ASN DEL PRIMER SALTO PUBLICO (NULLABLE) Y LOS CRITERIOS DE CGNAT QUE SE CUMPLIERON EN LA TRAZA.
public record TopologyUpstream(Ip egress, boolean cgnat, int privateLevels, Asn egressAsn,
                               Set<CgnatCriterion> reasons) {
    // CRITERIO DE DETECCION DE CGNAT (RFC 6598): RANGO COMPARTIDO 100.64/10, CAPAS DE NAT, O AS DEL PRIMER PUBLICO ==
    // AS PUBLICO.
    public enum CgnatCriterion {SHARED_RANGE, PRIVATE_LAYERS, SAME_ASN}
}
