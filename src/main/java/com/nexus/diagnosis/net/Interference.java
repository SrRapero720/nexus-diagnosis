package com.nexus.diagnosis.net;

import java.util.List;

/**
 * Foto agregada de interferencia (§5/§10/§11): el veredicto de interceptacion TLS, la auditoria de raices, la
 * configuracion de proxy, el estado de los servicios de red y la capacidad ETW. Es el unico handoff que X+1
 * lee de una vez para pintar la tarjeta de interferencia. Es solo datos; no realiza ninguna lectura por si mismo.
 */
public record Interference(TlsInspect.Verdict tls, RootStore.Audit roots, ProxyConfig.ProxyState proxy,
                           List<NetServices.Service> services, Etw.EtwCapability etw) {}
