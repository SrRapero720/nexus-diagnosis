package com.nexus.diagnosis.data;

import com.nexus.diagnosis.net.ProxyConfig;
import com.nexus.diagnosis.net.TlsInspect;
import com.nexus.diagnosis.win.Etw;
import com.nexus.diagnosis.win.NetServices;
import com.nexus.diagnosis.win.RootStore;

import java.util.List;

/**
 * Foto agregada de interferencia: el veredicto de interceptacion TLS, la auditoria de raices, la configuracion
 * de proxy, el estado de los servicios de red y la capacidad ETW. Es el handoff de datos que alimenta la
 * tarjeta de interferencia. Es solo datos; no realiza ninguna lectura por si mismo.
 */
public record Interference(TlsInspect.Verdict tls, RootStore.Audit roots, ProxyConfig.ProxyState proxy,
                           List<NetServices.Service> services, Etw.EtwCapability etw) {
}
