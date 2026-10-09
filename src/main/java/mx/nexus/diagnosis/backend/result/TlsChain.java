package mx.nexus.diagnosis.backend.result;

import mx.nexus.diagnosis.backend.TlsInspect;

import java.time.Instant;

// RESULTADO POR HOST: ESTADO, DETALLE CON EL CRITERIO QUE DISPARO, CAMPOS DE LA CADENA Y ANCLA RECUPERADA.
public record TlsChain(String host, TlsInspect.State state, String detail, String leafSubject, String leafIssuer,
                       String leafIssuerOrg, int chainLen, String topSubject, String topIssuer,
                       Instant notBefore, Instant notAfter, String protocol, String cipher, String anchor) {}
