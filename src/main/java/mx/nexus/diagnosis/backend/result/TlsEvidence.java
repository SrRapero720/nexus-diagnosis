package mx.nexus.diagnosis.backend.result;

import java.time.Instant;

// EVIDENCIA TLS PARA CLASIFICACIÓN PURA: ESTADOS DE TRES PRUEBAS, CADENA PRESENTADA Y ANCLA PKIX.
// CONSERVA SUJETO, ORGANIZACIÓN, SPKI Y FECHA INICIAL DEL ANCLA, SIN CONSULTAR RED NI CERTIFICADOS.
public record TlsEvidence(String host, boolean tcpConnected, boolean captureHandshake, boolean handshakeKilled,
                          boolean windowsAvailable, boolean cacertsOk, boolean windowsOk,
                          String leafSubject, String leafIssuer, String leafIssuerOrg, int chainLen,
                          String topSubject, String topIssuer, Instant notBefore, Instant notAfter,
                          String protocol, String cipher, String anchorSubject, String anchorOrg,
                          String anchorSpki, Instant anchorNotBefore, boolean anchorInCacerts) {}
