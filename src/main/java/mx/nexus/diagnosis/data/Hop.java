package mx.nexus.diagnosis.data;

/**
 * Salto de una traza por TTL, compartido por la traza, Hot Visor, la topología, el reporte y MCP.
 *
 * @param n TTL del salto, desde 1
 * @param ip dirección que respondió; null si ninguna sonda contestó
 * @param host nombre inverso (PTR); vacío si no se pidió o no resolvió
 * @param ms tiempo de cada sonda ("1.2 ms · * · 1.4 ms"); vacío sin respuesta
 */
public record Hop(int n, Ip ip, String host, String ms) {
    public Hop {
        host = host == null ? "" : host;
        ms = ms == null ? "" : ms;
    }

    /** Verdadero si alguna sonda del salto respondió. */
    public boolean ok() {
        return ip != null;
    }
}
