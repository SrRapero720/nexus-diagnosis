package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;

import java.util.List;

/**
 * Interferencia del propio equipo sobre el tráfico: inspección TLS, almacén de raíces, proxy/WPAD, servicios de red y
 * capacidad ETW. Una parte es null si no se midió.
 */
public record Interference(TlsInspect.Verdict tls, RootStore.Audit roots, ProxyConfig.ProxyState proxy,
                           List<NetServices.Service> services, Etw.EtwCapability etw) {
    /** Mide todas las partes; bloqueante (TLS, registro y servicios), se llama desde un hilo de fondo. */
    public static Interference capture() {
        RootStore.Audit roots = RootStore.audit();
        return new Interference(TlsInspect.inspect(roots), roots, ProxyConfig.capture(), NetServices.services(), Etw.probe());
    }
}
