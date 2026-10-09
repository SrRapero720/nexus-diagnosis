package mx.nexus.diagnosis.backend.result;

import mx.nexus.diagnosis.backend.ProxyConfig;
import mx.nexus.diagnosis.backend.TlsInspect;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;

import java.util.List;

// DATOS AGREGADOS DE INTERFERENCIA: TLS, RAÍCES, PROXY, SERVICIOS DE RED Y CAPACIDAD ETW.
// ALIMENTAN LA TARJETA DE INTERFERENCIA SIN REALIZAR LECTURAS POR SÍ MISMOS.
public record Interference(TlsInspect.Verdict tls, RootStore.Audit roots, ProxyConfig.ProxyState proxy,
                           List<NetServices.Service> services, Etw.EtwCapability etw) {}
