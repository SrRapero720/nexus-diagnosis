package com.nexus.diagnosis.data;

import com.nexus.diagnosis.net.ProxyConfig;
import com.nexus.diagnosis.net.TlsInspect;
import com.nexus.diagnosis.win.Etw;
import com.nexus.diagnosis.win.NetServices;
import com.nexus.diagnosis.win.RootStore;

import java.util.List;

// DATOS AGREGADOS DE INTERFERENCIA: TLS, RAÍCES, PROXY, SERVICIOS DE RED Y CAPACIDAD ETW.
// ALIMENTAN LA TARJETA DE INTERFERENCIA SIN REALIZAR LECTURAS POR SÍ MISMOS.
public record Interference(TlsInspect.Verdict tls, RootStore.Audit roots, ProxyConfig.ProxyState proxy,
                           List<NetServices.Service> services, Etw.EtwCapability etw) {}
