package mx.nexus.diagnosis.backend.result;

// AGREGADO DE UNA COMPROBACION MULTI-TIPO: CUANTOS RESPONDIERON, CUANTOS SE PIDIERON Y LA SUMA DE SUS RTT, MAS LA
// LATENCIA DE UNA CONSULTA CON BIT DO (DNSSEC), SU BANDERA AD Y SI ESA CONSULTA CAYO EN SERVFAIL.
public record DnsAggregate(int ok, int total, double sumMs, double dnssecMs, boolean ad, boolean dnssecFail) {}
