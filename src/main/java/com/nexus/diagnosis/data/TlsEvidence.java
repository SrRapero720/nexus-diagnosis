package com.nexus.diagnosis.data;

import java.time.Instant;

/**
 * Evidencia bruta de un host lista para clasificar: estados de las tres pruebas, campos de la cadena
 * presentada para mostrar y el ancla recuperada por PKIX (sujeto/O/SPKI/NotBefore) de la pasada validante.
 * Es un tipo plano de primitivas para que {@link #classify} sea pura y probable sin red ni certificados.
 */
public record TlsEvidence(String host, boolean tcpConnected, boolean captureHandshake, boolean handshakeKilled,
                          boolean windowsAvailable, boolean cacertsOk, boolean windowsOk,
                          String leafSubject, String leafIssuer, String leafIssuerOrg, int chainLen,
                          String topSubject, String topIssuer, Instant notBefore, Instant notAfter,
                          String protocol, String cipher, String anchorSubject, String anchorOrg,
                          String anchorSpki, Instant anchorNotBefore, boolean anchorInCacerts) {
}
