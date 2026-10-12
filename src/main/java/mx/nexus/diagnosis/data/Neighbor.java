package mx.nexus.diagnosis.data;

/**
 * Entrada de la tabla de vecinos ARP (IPv4) o NDP (IPv6): la MAC que el enlace resolvió para una dirección.
 *
 * @param ifIndex interfaz en la que se resolvió
 * @param ip dirección del vecino
 * @param mac dirección física resuelta, siempre unicast
 * @param state estado NL_NEIGHBOR_STATE: 2 sondeo, 3 demora, 4 obsoleta, 5 alcanzable, 6 permanente
 */
public record Neighbor(int ifIndex, Ip ip, Mac mac, int state) {
    /** Verdadero si la resolución sigue vigente (alcanzable o estática); una entrada obsoleta pudo ser de otro equipo. */
    public boolean reliable() {
        return state >= 5 && state <= 6 && mac != null && mac.unicast();
    }
}
