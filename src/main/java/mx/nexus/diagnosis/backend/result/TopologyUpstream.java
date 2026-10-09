package mx.nexus.diagnosis.backend.result;

import java.util.Set;

// RESULTADO DE LA CADENA ASCENDENTE: SALIDA WAN (PRIMER PUBLICO), BANDERA CGNAT, NIVELES PRIVADOS, EL ASN DEL PRIMER
// SALTO PUBLICO (NULLABLE) Y LOS CRITERIOS DE CGNAT QUE SE CUMPLIERON EN LA TRAZA.
public record TopologyUpstream(String egress, boolean cgnat, int privateLevels, Asn egressAsn,
                               Set<CgnatCriterion> reasons) {
    // CRITERIO DE DETECCION DE CGNAT (RFC 6598): RANGO COMPARTIDO 100.64/10, CAPAS DE NAT, O AS DEL PRIMER PUBLICO ==
    // AS PUBLICO.
    public enum CgnatCriterion {SHARED_RANGE, PRIVATE_LAYERS, SAME_ASN}
}
