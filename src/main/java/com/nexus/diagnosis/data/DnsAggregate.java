package com.nexus.diagnosis.data;

/**
 * Agregado de una comprobacion multi-tipo: cuantos respondieron, cuantos se pidieron y la suma de sus RTT,
 * mas la latencia de una consulta con bit DO (DNSSEC), su bandera AD y si esa consulta cayo en SERVFAIL.
 */
public record DnsAggregate(int ok, int total, double sumMs, double dnssecMs, boolean ad, boolean dnssecFail) {
}
