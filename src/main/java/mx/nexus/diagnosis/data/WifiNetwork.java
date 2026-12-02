package mx.nexus.diagnosis.data;

/**
 * Red Wi-Fi disponible según wlansvc: SSID, calidad de señal de 0 a 100, seguridad, cifrado, si se puede conectar, si es
 * la conexión actual, el perfil guardado que la cubre (vacío sin perfil) y cuántos BSSID la anuncian.
 */
public record WifiNetwork(String ssid, int signal, Security security, String cipher, boolean connectable, boolean connected,
                          String profile, int bssids) {
    /** Seguridad de la red según DOT11_AUTH_ALGORITHM y si exige cifrado. */
    public enum Security {OPEN, WEP, WPA_PERSONAL, WPA_ENTERPRISE, WPA2_PERSONAL, WPA2_ENTERPRISE, WPA3_PERSONAL, WPA3_ENTERPRISE,
        OWE, OTHER}

    /** Normaliza el SSID, la seguridad y el perfil nulos. */
    public WifiNetwork {
        ssid = ssid == null ? "" : ssid;
        security = security == null ? Security.OTHER : security;
        profile = profile == null ? "" : profile;
    }

    /** Seguridad correspondiente al algoritmo DOT11_AUTH_ALGORITHM. La autenticación abierta con cifrado es WEP. */
    public static Security security(int auth, boolean secured) {
        return switch (auth) {
            case 1 -> secured ? Security.WEP : Security.OPEN;
            case 2 -> Security.WEP;
            case 3 -> Security.WPA_ENTERPRISE;
            case 4 -> Security.WPA_PERSONAL;
            case 6 -> Security.WPA2_ENTERPRISE;
            case 7 -> Security.WPA2_PERSONAL;
            case 8, 11 -> Security.WPA3_ENTERPRISE;
            case 9 -> Security.WPA3_PERSONAL;
            case 10 -> Security.OWE;
            default -> Security.OTHER;
        };
    }
}
