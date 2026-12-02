package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Historial del escáner persistente en una ventana de tiempo: pings agrupados por minuto, eventos de red y trazas
 * guardadas, cada lista del más viejo al más nuevo.
 */
public record History(long from, long to, List<Bucket> buckets, List<Event> events, List<Trace> traces) {
    /** Copia defensivamente las listas. */
    public History {
        buckets = List.copyOf(buckets);
        events = List.copyOf(events);
        traces = List.copyOf(traces);
    }

    /** Clase de evento del historial. */
    public enum Kind {
        INTERNET_LOST, INTERNET_RESTORED, GATEWAY_LOST, GATEWAY_RESTORED, NETWORK_LOST, NETWORK_RESTORED, ADAPTER_CHANGED,
        IP_CHANGED, GATEWAY_CHANGED, DNS_FAILURE, DNS_RESTORED, LATENCY_SPIKE, PACKET_LOSS, ROUTE_CHANGED, WINDOWS_ERROR,
        SCANNER_STARTED, SCANNER_STOPPED
    }

    /** Pings de un minuto: inicio del minuto, enviados, perdidos y latencia mínima, media y máxima en ms (-1 sin respuestas). */
    public record Bucket(long minute, int sent, int lost, double min, double avg, double max) {
        /** Devuelve el porcentaje de pérdida del minuto. */
        public double loss() {
            return this.sent == 0 ? 0 : 100.0 * this.lost / this.sent;
        }
    }

    /** Suceso de red con su hora, clase, estado y un texto breve en español. */
    public record Event(long at, Kind kind, State state, String text) {}

    /** Traza guardada: destino, IP por salto (vacía si no respondió) y el cambio frente a la anterior (vacío sin cambio). */
    public record Trace(long at, String target, List<String> hops, String change) {
        /** Copia la lista de saltos para que el registro sea inmutable. */
        public Trace {
            hops = List.copyOf(hops);
        }
    }

    /** Intervalo con datos guardados, con ambos extremos en 0 sin historial. */
    public record Span(long from, long to) {}
}
