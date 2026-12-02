package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Estado del router como puerta de enlace UPnP (IGD) leído solo con acciones de consulta.
 *
 * @param present verdadero si un IGD respondió y entregó su descripción
 * @param host IP del IGD, null si no hay
 * @param friendlyName nombre visible del IGD
 * @param manufacturer fabricante declarado
 * @param modelName modelo declarado
 * @param modelNumber número de modelo declarado
 * @param server cabecera SERVER del anuncio SSDP (sistema y pila UPnP)
 * @param version versión del IGD (1 o 2), cero sin IGD
 * @param externalIp IP WAN que informa el router, null si no la dio
 * @param connectionStatus estado de la conexión WAN (Connected, Disconnected...)
 * @param connectionType tipo de conexión WAN (IP_Routed, IP_Bridged...)
 * @param natEnabled verdadero si el router informó NAT activo
 * @param uptimeSeconds segundos conectado según el router, cero si no lo dio
 * @param accessType medio WAN (DSL, Cable, Ethernet...)
 * @param upstreamBps velocidad física de subida en bit/s, cero si no la dio
 * @param downstreamBps velocidad física de bajada en bit/s, cero si no la dio
 * @param mappings redirecciones de puertos abiertas por UPnP
 * @param truncated verdadero si había más redirecciones que el tope leído
 * @param doubleNat verdadero si la IP WAN del router es privada: hay otro NAT antes de Internet
 * @param cgnat verdadero si la IP WAN del router es del espacio compartido del operador (100.64/10)
 * @param findings observaciones de seguridad y conectividad
 * @param state veredicto
 * @param summary explicación en español
 * @param at instante de la medición (epoch ms)
 */
public record UpnpResult(boolean present, Ip host, String friendlyName, String manufacturer, String modelName,
                         String modelNumber, String server, int version, Ip externalIp, String connectionStatus,
                         String connectionType, boolean natEnabled, long uptimeSeconds, String accessType,
                         long upstreamBps, long downstreamBps, List<Mapping> mappings, boolean truncated,
                         boolean doubleNat, boolean cgnat, List<Finding> findings, State state, String summary, long at) {
    /** Copia defensivamente las listas y normaliza el estado nulo a neutro. */
    public UpnpResult {
        mappings = mappings == null ? List.of() : List.copyOf(mappings);
        findings = findings == null ? List.of() : List.copyOf(findings);
        state = state == null ? State.NEUTRAL : state;
    }

    /**
     * Redirección de puerto creada por UPnP.
     *
     * @param protocol TCP o UDP
     * @param externalPort puerto público
     * @param internalClient equipo de la red que recibe el tráfico, null si el router no dio una IP válida
     * @param internalPort puerto en ese equipo
     * @param description descripción que dejó el programa que la abrió
     * @param enabled verdadero si está activa
     * @param leaseSeconds segundos restantes, cero significa permanente
     * @param remoteHost remitente permitido, vacío significa cualquiera
     */
    public record Mapping(String protocol, int externalPort, Ip internalClient, int internalPort, String description,
                          boolean enabled, long leaseSeconds, String remoteHost) {}
}
