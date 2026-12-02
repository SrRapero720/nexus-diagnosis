package mx.nexus.diagnosis.data;

/** Interfaz WLAN del equipo: GUID con llaves, descripción del controlador y estado de wlansvc. */
public record WifiInterface(String guid, String description, State state) {
    /** Estado WLAN_INTERFACE_STATE de la interfaz. */
    public enum State {NOT_READY, CONNECTED, AD_HOC, DISCONNECTING, DISCONNECTED, ASSOCIATING, DISCOVERING, AUTHENTICATING, UNKNOWN}

    /** Estado correspondiente al valor nativo de WLAN_INTERFACE_STATE. */
    public static State state(int code) {
        return code >= 0 && code < State.UNKNOWN.ordinal() ? State.values()[code] : State.UNKNOWN;
    }
}
