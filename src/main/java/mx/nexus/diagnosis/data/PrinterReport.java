package mx.nexus.diagnosis.data;

import java.util.List;

/**
 * Diagnóstico de una impresora por IP: identidad, estado, consumibles, resultado de cada protocolo y recomendaciones.
 *
 * @param target dirección diagnosticada
 * @param at fin del diagnóstico (epoch ms)
 * @param vendor fabricante deducido del modelo anunciado
 * @param model fabricante y modelo anunciados
 * @param name nombre o descripción anunciados
 * @param firmware versión de firmware anunciada por IPP
 * @param serial número de serie anunciado por SNMP o eSCL
 * @param state GOOD lista o imprimiendo, AMBER con avisos, BAD detenida o con fallas, NEUTRAL sin estado legible
 * @param status estado en texto ("Lista", "Imprimiendo", "Detenida"...)
 * @param alerts avisos que reporta la propia impresora
 * @param supplies consumibles con su nivel
 * @param probes resultado de cada protocolo probado
 * @param advice recomendaciones ordenadas de la más grave a la informativa
 */
public record PrinterReport(Ip target, long at, String vendor, String model, String name, String firmware, String serial,
                            State state, String status, List<String> alerts, List<Supply> supplies, List<Probe> probes,
                            List<Advice> advice) {
    /** Normaliza los textos y el estado nulos y copia defensivamente las listas. */
    public PrinterReport {
        vendor = vendor == null ? "" : vendor;
        model = model == null ? "" : model;
        name = name == null ? "" : name;
        firmware = firmware == null ? "" : firmware;
        serial = serial == null ? "" : serial;
        state = state == null ? State.NEUTRAL : state;
        status = status == null ? "" : status;
        alerts = alerts == null ? List.of() : List.copyOf(alerts);
        supplies = supplies == null ? List.of() : List.copyOf(supplies);
        probes = probes == null ? List.of() : List.copyOf(probes);
        advice = advice == null ? List.of() : List.copyOf(advice);
    }

    /**
     * Consumible y su nivel.
     *
     * @param name nombre anunciado (color o tipo)
     * @param level porcentaje 0..100, -1 desconocido o -3 cuando solo informa que aún queda
     */
    public record Supply(String name, int level) {}

    /**
     * Resultado de un protocolo: GOOD disponible y seguro, AMBER disponible con riesgo, BAD expuesto o con falla y
     * NEUTRAL cerrado o sin respuesta.
     *
     * @param protocol nombre del protocolo
     * @param port puerto probado o 0 si no aplica
     * @param state estado del protocolo
     * @param detail lo observado, en español
     */
    public record Probe(String protocol, int port, State state, String detail) {}

    /**
     * Recomendación con su severidad, el texto para el usuario y la documentación oficial que la respalda.
     *
     * @param severity BAD urgente, AMBER conveniente, NEUTRAL informativa y GOOD capacidad positiva
     * @param text recomendación en español
     * @param url documentación del fabricante o una guía genérica
     */
    public record Advice(State severity, String text, String url) {}
}
