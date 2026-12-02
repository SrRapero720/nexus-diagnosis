package mx.nexus.diagnosis.data;

/**
 * Perfil Wi-Fi guardado: nombre, si es de todos los usuarios o de directiva de grupo, SSID, autenticación y cifrado
 * tal como los escribe el XML de Windows, y si conecta automáticamente. Nunca incluye la clave.
 */
public record WifiProfile(String name, boolean allUsers, boolean groupPolicy, String ssid, String authentication,
                          String encryption, boolean autoConnect) {}
