package mx.nexus.diagnosis.report;

import mx.nexus.diagnosis.data.EventReport;
import mx.nexus.diagnosis.data.LinkReport;
import mx.nexus.diagnosis.data.NatResult;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.data.TcpReport;

/** Veredictos y textos que comparten la ventana y el PDF para el enlace físico, la salud TCP, los eventos y el NAT. */
public final class ProbeVerdict {
    private ProbeVerdict() {}

    /** Devuelve el estado del aviso NAT: la NAT moderada de un router doméstico solo informa y nunca abre un aviso. */
    public static State natNotice(final NatResult nat) {
        if (nat == null) return State.NEUTRAL;
        return nat.gaming() == NatResult.Gaming.MODERATE && !nat.cgnat() ? State.NEUTRAL : nat.state();
    }

    /** Devuelve el estado de lectura de un canal del registro de Windows en palabras. */
    public static String channelText(final EventReport.Status status) {
        return switch (status) {
            case READ -> "Leído";
            case DISABLED -> "Deshabilitado";
            case ABSENT -> "No existe";
            case DENIED -> "Sin permiso";
            case FAILED -> "Falló";
            case UNAVAILABLE -> "Sin API de eventos";
        };
    }

    /** Devuelve el estado de un canal: leído es correcto, deshabilitado o ausente queda gris y una lectura fallida en ámbar. */
    public static State channelState(final EventReport.Status status) {
        return switch (status) {
            case READ -> State.GOOD;
            case DISABLED, ABSENT, UNAVAILABLE -> State.DISABLED;
            case DENIED, FAILED -> State.AMBER;
        };
    }

    /** Devuelve el nivel de un evento de Windows en palabras. */
    public static String levelText(final int level) {
        return switch (level) {
            case 1 -> "Crítico";
            case 2 -> "Error";
            case 3 -> "Advertencia";
            default -> "Información";
        };
    }

    /** Devuelve el estado de un evento: crítico o error es malo, advertencia o incidente informativo es ámbar. */
    public static State eventState(final EventReport.Event event) {
        if (event.error()) return State.BAD;
        return event.level() == 3 || event.incident() ? State.AMBER : State.NEUTRAL;
    }

    /** Devuelve el resultado de la medición TCP en palabras. */
    public static String tcpOutcomeText(final TcpReport.Outcome outcome) {
        return switch (outcome) {
            case OK -> "Medida";
            case NOT_ELEVATED -> "Requiere administrador";
            case UNAVAILABLE -> "Sin ESTATS en este Windows";
            case NO_CONNECTIONS -> "Sin conexiones activas";
            case CANCELLED -> "Cancelada";
            case FAILED -> "Falló";
        };
    }

    /** Devuelve el dúplex negociado en palabras. */
    public static String duplexText(final LinkReport.Duplex duplex) {
        return switch (duplex) {
            case FULL -> "full duplex";
            case HALF -> "half duplex";
            case UNKNOWN -> "dúplex sin dato";
        };
    }

    /** Devuelve la gravedad de una observación en palabras: una neutral solo informa. */
    public static String findingText(final State state) {
        return switch (state) {
            case GOOD -> "Correcto";
            case AMBER -> "Advertencia";
            case BAD -> "Problema";
            case NEUTRAL -> "Informativo";
            case DISABLED -> "No aplica";
        };
    }
}
