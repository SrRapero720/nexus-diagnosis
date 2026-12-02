package mx.nexus.diagnosis.data;

/**
 * Resultado de una acción sobre el sistema: si Windows la confirmó, el código nativo (0, Win32, RAS o HRESULT) y un
 * mensaje en español para el usuario.
 */
public record ControlResult(boolean ok, int code, String message) {
    /** Normaliza el mensaje nulo a vacío. */
    public ControlResult {
        message = message == null ? "" : message;
    }

    /** Crea un resultado exitoso con su mensaje. */
    public static ControlResult done(String message) {
        return new ControlResult(true, 0, message);
    }

    /** Crea un resultado fallido con el código nativo y su mensaje. */
    public static ControlResult failed(int code, String message) {
        return new ControlResult(false, code, message);
    }
}
