package com.nexus.diagnosis.data;

import com.nexus.diagnosis.net.TlsInspect;

import java.time.Instant;

/**
 * Resultado por host: estado, detalle con el criterio que disparo, campos de la cadena y ancla recuperada.
 */
public record TlsChain(String host, TlsInspect.State state, String detail, String leafSubject, String leafIssuer,
                       String leafIssuerOrg, int chainLen, String topSubject, String topIssuer,
                       Instant notBefore, Instant notAfter, String protocol, String cipher, String anchor) {
}
