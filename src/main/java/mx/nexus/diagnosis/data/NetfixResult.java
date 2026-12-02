package mx.nexus.diagnosis.data;

import java.util.List;

/** Resultado de las reparaciones de red: un paso por acción y si Windows necesita reiniciarse para aplicarlas. */
public record NetfixResult(List<Step> steps, boolean rebootRequired) {
    /** Paso de reparación con su nombre, si Windows lo confirmó, el código nativo y un mensaje en español. */
    public record Step(String name, boolean ok, int code, String message) {}

    /** Copia la lista de pasos para que el registro sea inmutable. */
    public NetfixResult {
        steps = List.copyOf(steps);
    }

    /** Verdadero si todos los pasos terminaron bien. */
    public boolean ok() {
        for (final Step step: this.steps) if (!step.ok()) return false;
        return true;
    }
}
