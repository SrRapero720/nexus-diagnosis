package mx.nexus.diagnosis.data;

import java.util.Locale;
import java.util.Objects;

/**
 * WAN validada de una conexión: la ruta privada por la que salen sus flujos y la IP pública que les asigna el NAT.
 * Vive mientras su rama privada exista en la topología; el validador reemplaza su IP pública cuando cambia.
 *
 * @param connection conexión del equipo que originó los flujos
 * @param hop dirección privada del router WAN en la ruta; null si la ruta privada no se pudo observar
 * @param branchId nodo del mapa que representa esa ruta privada; vacío si la WAN no tiene rama observada
 * @param publicIp IP pública que el NAT asignó a los flujos
 * @param flows flujos UDP distintos que confirmaron la WAN en su última validación
 * @param rounds rondas del validador que confirmaron esta misma ruta con esta misma IP pública
 * @param validatedAt instante de la última validación (epoch ms)
 */
public record Wan(Connection connection, Ip hop, String branchId, Ip publicIp, int flows, int rounds, long validatedAt) {
    /** Normaliza el identificador de rama nulo a vacío. */
    public Wan {
        branchId = branchId == null ? "" : branchId;
    }

    /**
     * Conexión IPv4 de un adaptador hacia Internet: el origen y la puerta de enlace que usan sus flujos WAN.
     * La identidad es el adaptador, su índice, el origen y la puerta de enlace; el nombre solo se muestra.
     *
     * @param name nombre visible del adaptador
     * @param adapterId GUID del adaptador
     * @param ifIndex índice IPv4 de la interfaz
     * @param source dirección IPv4 del equipo en esa conexión
     * @param gateway siguiente salto de la ruta a Internet; null en enlaces punto a punto sin puerta de enlace
     */
    public record Connection(String name, String adapterId, int ifIndex, Ip source, Ip gateway) {
        /** Prefijo común de los nodos del mapa que esta conexión observa hacia el operador. */
        public String routeScope() {
            return "path:" + ifIndex + ':' + source + ':' + (gateway == null ? "" : gateway);
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Connection connection && ifIndex == connection.ifIndex
                    && adapterId.equalsIgnoreCase(connection.adapterId) && source.equals(connection.source)
                    && Objects.equals(gateway, connection.gateway);
        }

        @Override
        public int hashCode() {
            return Objects.hash(adapterId.toLowerCase(Locale.ROOT), ifIndex, source, gateway);
        }
    }
}
