package mx.nexus.diagnosis.data;

/**
 * Agregado de una comprobación multitipo con respuestas recibidas, pedidas y suma de RTT, más la consulta con bit DO
 * (DNSSEC).
 */
public record DnsAggregate(int ok, int total, double sumMs, double dnssecMs, boolean ad, boolean dnssecFail) {}
