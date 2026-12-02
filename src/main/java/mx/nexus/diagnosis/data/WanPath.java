package mx.nexus.diagnosis.data;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Conexión con sus WAN validadas y la cobertura de la última ronda del validador sobre ella.
 *
 * @param connection conexión medida
 * @param wans WAN vigentes de la conexión, con o sin rama privada observada
 * @param attempted flujos UDP intentados en la última ronda
 * @param answered flujos cuyo mapeo público se mantuvo antes y después de la traza
 * @param destinations servidores STUN distintos que respondieron a esos flujos
 * @param sufficient calculado: ocho flujos estables hacia al menos dos servidores bastan para afirmar que no hubo salidas
 * @param multipleEgress calculado: los flujos salen por varias WAN (dos IP públicas con dos flujos cada una o dos ramas)
 */
public record WanPath(Wan.Connection connection, List<Wan> wans, int attempted, int answered, int destinations,
                      boolean sufficient, boolean multipleEgress) {
    /** Copia defensivamente las WAN y calcula si la muestra basta y si hay varias salidas. */
    public WanPath {
        wans = List.copyOf(wans);
        sufficient = answered >= 8 && destinations >= 2;
        // UNA IP VISTA POR UN SOLO FLUJO PUEDE SER UN MAPEO SUELTO DEL NAT; DOS RAMAS PRIVADAS SON DOS RUTAS OBSERVADAS
        Map<Ip, Integer> flows = new HashMap<>();
        for (Wan wan: wans) flows.merge(wan.publicIp(), wan.flows(), Integer::sum);
        multipleEgress = flows.values().stream().filter(count -> count >= 2).count() > 1
                || wans.stream().map(Wan::branchId).filter(id -> !id.isEmpty()).distinct().count() > 1;
    }

    /** Conexión con sus WAN y la cobertura de su última ronda; los indicadores se calculan. */
    public WanPath(Wan.Connection connection, List<Wan> wans, int attempted, int answered, int destinations) {
        this(connection, wans, attempted, answered, destinations, false, false);
    }

    /** IP públicas distintas por las que salen los flujos de la conexión. */
    public List<Ip> publics() {
        return wans.stream().map(Wan::publicIp).distinct().sorted().toList();
    }
}
