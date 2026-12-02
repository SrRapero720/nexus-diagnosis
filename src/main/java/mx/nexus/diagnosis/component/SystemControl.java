package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AdapterBinding;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.BluetoothPan;
import mx.nexus.diagnosis.data.ControlResult;
import mx.nexus.diagnosis.data.HotspotState;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.NetProfile;
import mx.nexus.diagnosis.data.VpnEntry;
import mx.nexus.diagnosis.data.WifiInterface;
import mx.nexus.diagnosis.data.WifiNetwork;
import mx.nexus.diagnosis.data.WifiProfile;
import mx.nexus.diagnosis.nativebridge.Bluetooth;
import mx.nexus.diagnosis.nativebridge.Hotspot;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NetAdapters;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.Ras;
import mx.nexus.diagnosis.nativebridge.Registry;
import mx.nexus.diagnosis.nativebridge.Win32Exception;
import mx.nexus.diagnosis.nativebridge.WinInet;
import mx.nexus.diagnosis.nativebridge.Wifi;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Fachada de las acciones sobre Windows que exponen el MCP y la vista Herramientas: Wi-Fi, Bluetooth PAN, VPN, punto de
 * acceso móvil, proxy, privacidad de red y propiedades de adaptador. Cada acción valida su entrada, exige administrador
 * cuando Windows lo pide, registra sin secretos y tiene plazo, así que se invoca desde {@code Threads.control()}, que
 * además las ejecuta de una en una. Las contraseñas llegan como String desde la interfaz y el MCP: solo sus copias
 * nativas se borran, la cadena Java vive hasta que la recoge el recolector de basura.
 */
public final class SystemControl {
    private static final Marker IT = MarkerManager.getMarker(SystemControl.class.getSimpleName());

    // PLAZOS: BARRIDO WI-FI, CONFIRMACION DE WlanConnect, MARCADO Y COLGADO RAS Y ENLACE PAN
    private static final long SCAN_WAIT_MS = 4_000, CONNECT_TIMEOUT_MS = 20_000, DISCONNECT_TIMEOUT_MS = 5_000, POLL_MS = 250;
    private static final long DIAL_TIMEOUT_MS = 90_000, HANG_UP_TIMEOUT_MS = 10_000, PAN_TIMEOUT_MS = 15_000, PAN_POLL_MS = 500;

    // CODIGOS WIN32 Y HRESULT QUE LA FACHADA INTERPRETA
    private static final int ERROR_ACCESS_DENIED = 5, ERROR_INVALID_PARAMETER = 87, ERROR_NOT_FOUND = 1168, ERROR_TIMEOUT = 1460,
            E_INVALIDARG = 0x80070057, UNCONFIRMED = -1;
    private static final int SSID_BYTES = 32, PROFILE_CHARS = 255, URL_CHARS = 2_048, PROXY_CHARS = 1_024, BYPASS_CHARS = 4_096;

    // TEXTO DE ENTRADA: SIN CARACTERES DE CONTROL. LAS CLAVES WPA SON ASCII IMPRIMIBLE DE 8 A 63 O 64 HEXADECIMALES
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cntrl}\\p{Cf}]"), PASSPHRASE = Pattern.compile("[\\x20-\\x7E]{8,63}"),
            NETWORK_KEY = Pattern.compile("[0-9A-Fa-f]{64}"), GUID = Pattern.compile("\\{?[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\\}?"),
            HOST = Pattern.compile("[A-Za-z0-9._\\-:\\[\\]]{1,128}"), PROXY = Pattern.compile("[A-Za-z0-9._\\-:\\[\\]=;/]+"),
            COMPONENT = Pattern.compile("[A-Za-z0-9_]{1,64}");
    // ENLACES QUE SOSTIENEN LA SALIDA: IPv4, IPv6, CONMUTADOR HYPER-V Y PUENTE. LOS DOS ULTIMOS HACEN DEL ADAPTADOR EL
    // TRANSPORTE DE UN vEthernet O DE UN PUENTE (ifType 209). MEDIO FISICO 10 ES BLUETOOTH (NDIS_PHYSICAL_MEDIUM)
    private static final Set<String> CARRIERS = Set.of("ms_tcpip", "ms_tcpip6", "vms_pp", "ms_bridge"), SWITCHES = Set.of("vms_pp", "ms_bridge");
    private static final int IF_BRIDGE = 209, MEDIUM_BLUETOOTH = 10;
    private static final String INET = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    private static final String ADMIN = "Esta acción necesita permisos de administrador.";

    private SystemControl() {}

    /** Interfaces WLAN del equipo con su GUID, descripción y estado. */
    public static List<WifiInterface> wifiInterfaces() throws IOException {
        return Wifi.interfaces();
    }

    /** Redes disponibles en la interfaz (null usa la primera). Con rescan pide antes un barrido nuevo y tarda unos 4 s. */
    public static List<WifiNetwork> wifiNetworks(String guid, boolean rescan) throws IOException {
        return Wifi.networks(wlan(guid), rescan ? SCAN_WAIT_MS : 0);
    }

    /** Perfiles Wi-Fi guardados de la interfaz (null usa la primera), sin claves. */
    public static List<WifiProfile> wifiProfiles(String guid) throws IOException {
        return Wifi.profiles(wlan(guid));
    }

    /** XML de un perfil guardado con el material de la clave sustituido. */
    public static String wifiProfileXml(String guid, String profile) throws IOException {
        if (!text(profile, PROFILE_CHARS)) throw new IllegalArgumentException("Indica el nombre de un perfil Wi-Fi guardado.");
        return Wifi.profileXml(wlan(guid), profile);
    }

    /** Conecta la interfaz con un perfil guardado y espera hasta 20 s a que Windows confirme la asociación. */
    public static ControlResult wifiConnect(String guid, String profile) {
        if (!text(profile, PROFILE_CHARS)) return invalid("Indica el nombre de un perfil Wi-Fi guardado.");
        try {
            String id = wlan(guid);
            LOGGER.info(IT, "Wi-Fi connect requested with profile {} on {}", profile, id);
            int rc = Wifi.connect(id, profile);
            if (rc != 0) return logged("Wi-Fi connect", failed("conectar a la red Wi-Fi", rc));
            return logged("Wi-Fi connect", confirm(id, null, profile));
        } catch (IOException | IllegalArgumentException e) {
            return logged("Wi-Fi connect", failed("conectar a la red Wi-Fi", e));
        }
    }

    /** Igual que {@link #wifiJoin(String, String, String, boolean, boolean)} con un perfil que nunca se conecta solo. */

    /**
     * Se une a una red por SSID y contraseña: crea un perfil WPA2 o WPA3 personal según lo que anuncia la red (abierto sin
     * contraseña) o, con temporary, conecta sin guardarlo. El perfil se conecta solo con autoConnect, que únicamente el
     * usuario decide. Si Windows no confirma la conexión, un perfil nuevo se borra y uno que ya existía con ese nombre
     * vuelve tal como estaba.
     */
    public static ControlResult wifiJoin(String guid, String ssid, String passphrase, boolean temporary, boolean autoConnect) {
        if (ssid == null || ssid.isEmpty() || ssid.getBytes(StandardCharsets.UTF_8).length > SSID_BYTES || CONTROL.matcher(ssid).find())
            return invalid("El SSID debe tener de 1 a 32 bytes y ningún carácter de control.");
        boolean open = passphrase == null || passphrase.isEmpty();
        if (!open && !PASSPHRASE.matcher(passphrase).matches() && !NETWORK_KEY.matcher(passphrase).matches())
            return invalid("La contraseña Wi-Fi debe tener de 8 a 63 caracteres ASCII imprimibles o 64 dígitos hexadecimales.");
        if (!temporary && !Privilege.elevated()) return denied();
        try {
            String id = wlan(guid);
            WifiNetwork network = network(Wifi.networks(id, 0), ssid);
            if (network == null) network = network(Wifi.networks(id, SCAN_WAIT_MS), ssid);
            // UNA RED QUE NO APARECE EN EL BARRIDO SE TRATA COMO OCULTA Y SU SEGURIDAD SALE DE LA CONTRASEÑA
            WifiNetwork.Security security = network != null ? network.security()
                    : open ? WifiNetwork.Security.OPEN : WifiNetwork.Security.WPA2_PERSONAL;
            switch (security) {
                case OPEN -> {
                    if (!open) return invalid("La red es abierta y no lleva contraseña.");
                }
                case WPA2_PERSONAL, WPA3_PERSONAL -> {
                    if (open) return invalid("La red está protegida: indica su contraseña.");
                    if (security == WifiNetwork.Security.WPA3_PERSONAL && !PASSPHRASE.matcher(passphrase).matches())
                        return invalid("WPA3 solo admite una frase de paso de 8 a 63 caracteres.");
                }
                case WPA2_ENTERPRISE, WPA3_ENTERPRISE, WPA_ENTERPRISE ->
                        { return invalid("La red usa autenticación empresarial (802.1X): conéctala desde la configuración de Windows."); }
                default -> { return invalid("La red usa una seguridad obsoleta o no admitida (" + security + ")."); }
            }
            boolean wpa3 = security == WifiNetwork.Security.WPA3_PERSONAL, hidden = network == null;
            LOGGER.info(IT, "Wi-Fi join requested for SSID {} on {} ({}, hidden {}, temporary {}, auto {})", ssid, id, security, hidden,
                    temporary, autoConnect);
            if (temporary) {
                int rc = Wifi.connectTemporary(id, Wifi.profileXml(ssid, passphrase, wpa3, hidden, false));
                return logged("Wi-Fi join", rc != 0 ? failed("conectar a la red Wi-Fi", rc) : confirm(id, ssid, null));
            }
            // UN PERFIL CON ESE NOMBRE SE RESPALDA ANTES DE REEMPLAZARLO: SU CLAVE VIAJA CIFRADA POR WINDOWS, NUNCA EN CLARO
            Wifi.Stored previous = Wifi.stored(id, ssid);
            Wifi.ProfileWrite write = Wifi.saveProfile(id, Wifi.profileXml(ssid, passphrase, wpa3, hidden, autoConnect));
            if (write.code() != 0) {
                String reason = Wifi.reason(write.reason());
                return logged("Wi-Fi join", ControlResult.failed(write.code(), "Windows rechazó el perfil Wi-Fi: "
                        + (reason.isEmpty() ? Win32Exception.text(write.code()) : reason)));
            }
            int rc = Wifi.connect(id, ssid);
            ControlResult result = rc != 0 ? failed("conectar a la red Wi-Fi", rc) : confirm(id, ssid, null);
            if (result.ok()) return logged("Wi-Fi join", previous == null ? result
                    : ControlResult.done(result.message() + " Se reemplazó el perfil guardado de " + ssid + '.'));
            // UN PERFIL NUEVO CON UNA CLAVE EQUIVOCADA HARIA QUE WINDOWS REINTENTE SOLO: SE BORRA. UNO PREVIO VUELVE INTACTO
            if (previous == null) {
                Wifi.deleteProfile(id, ssid);
                return logged("Wi-Fi join", result);
            }
            Wifi.ProfileWrite restored = Wifi.restore(id, previous);
            return logged("Wi-Fi join", restored.code() == 0
                    ? ControlResult.failed(result.code(), result.message() + " Se restauró el perfil guardado de " + ssid + '.')
                    : ControlResult.failed(result.code(), result.message() + " No se pudo restaurar el perfil guardado de " + ssid + ": "
                    + Win32Exception.text(restored.code())));
        } catch (IOException | IllegalArgumentException e) {
            return logged("Wi-Fi join", failed("conectar a la red Wi-Fi", e));
        }
    }

    /** Desconecta la interfaz y espera a que deje la red. */
    public static ControlResult wifiDisconnect(String guid) {
        try {
            String id = wlan(guid);
            LOGGER.info(IT, "Wi-Fi disconnect requested on {}", id);
            int rc = Wifi.disconnect(id);
            if (rc != 0) return logged("Wi-Fi disconnect", failed("desconectar la red Wi-Fi", rc));
            long deadline = System.nanoTime() + DISCONNECT_TIMEOUT_MS * 1_000_000;
            while (System.nanoTime() < deadline) {
                if (Wifi.association(id).state() != WifiInterface.State.CONNECTED) return logged("Wi-Fi disconnect",
                        ControlResult.done("Wi-Fi desconectado."));
                Thread.sleep(POLL_MS);
            }
            return logged("Wi-Fi disconnect", ControlResult.failed(ERROR_TIMEOUT, "Windows no confirmó la desconexión."));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return ControlResult.failed(UNCONFIRMED, "Operación cancelada.");
        } catch (IOException | IllegalArgumentException e) {
            return logged("Wi-Fi disconnect", failed("desconectar la red Wi-Fi", e));
        }
    }

    /** Borra un perfil Wi-Fi guardado. */
    public static ControlResult wifiForget(String guid, String profile) {
        if (!text(profile, PROFILE_CHARS)) return invalid("Indica el nombre de un perfil Wi-Fi guardado.");
        if (!Privilege.elevated()) return denied();
        try {
            String id = wlan(guid);
            LOGGER.info(IT, "Wi-Fi forget requested for profile {} on {}", profile, id);
            int rc = Wifi.deleteProfile(id, profile);
            return logged("Wi-Fi forget", rc == 0 ? ControlResult.done("Perfil Wi-Fi borrado.") : rc == ERROR_NOT_FOUND
                    ? ControlResult.failed(rc, "No existe el perfil Wi-Fi " + profile + '.') : failed("borrar el perfil Wi-Fi", rc));
        } catch (IOException | IllegalArgumentException e) {
            return logged("Wi-Fi forget", failed("borrar el perfil Wi-Fi", e));
        }
    }

    /** Radio, dispositivos emparejados con su servicio NAP y adaptadores PAN de Windows. */
    public static BluetoothPan bluetoothPan() throws IOException {
        boolean radio = Bluetooth.radio();
        return new BluetoothPan(radio, radio ? Bluetooth.devices() : List.of(), NetAdapters.panLinks());
    }

    /**
     * Intenta abrir la red de área personal con el teléfono habilitando su servicio NAP (BluetoothSetServiceState) y espera
     * hasta 15 s a que suba un adaptador PAN. Windows documenta que eso instala el controlador del servicio. Que además
     * levante el enlace depende del teléfono, así que el resultado dice con honestidad lo que ocurrió.
     */
    public static ControlResult panConnect(String address) {
        return pan(address, true);
    }

    /** Cierra la red de área personal deshabilitando el servicio NAP del teléfono, lo que quita su controlador. */
    public static ControlResult panDisconnect(String address) {
        return pan(address, false);
    }

    /** Habilita o deshabilita los adaptadores PAN Bluetooth de Windows (MSFT_NetAdapter). */
    public static ControlResult panAdapter(boolean enabled) {
        if (!Privilege.elevated()) return denied();
        try {
            List<BluetoothPan.Link> links = NetAdapters.panLinks();
            if (links.isEmpty()) return ControlResult.failed(ERROR_NOT_FOUND, "Windows no tiene un adaptador PAN Bluetooth.");
            LOGGER.info(IT, "PAN adapter {} requested", enabled ? "enable" : "disable");
            for (BluetoothPan.Link link: links) {
                int rc = NetAdapters.adapter(link.ifIndex(), null, enabled ? NetAdapters.Action.ENABLE : NetAdapters.Action.DISABLE);
                if (rc != 0) return logged("PAN adapter", failed(enabled ? "habilitar el adaptador PAN" : "deshabilitar el adaptador PAN", rc));
            }
            return logged("PAN adapter", ControlResult.done(enabled ? "Adaptador PAN habilitado." : "Adaptador PAN deshabilitado."));
        } catch (IOException e) {
            return logged("PAN adapter", failed("cambiar el adaptador PAN", e));
        }
    }

    /** Entradas VPN y de marcado de la agenda del usuario y de todos los usuarios, con su estado. */
    public static List<VpnEntry> vpnEntries() throws IOException {
        return Ras.entries();
    }

    /**
     * Conecta la VPN de forma síncrona en el hilo que llama, con las credenciales guardadas o con user y password si se
     * indican (no se guardan). Corta el intento a los 90 s.
     */
    public static ControlResult vpnConnect(String name, String user, String password) {
        if (!text(name, Ras.NAME_CHARS)) return invalid("Indica el nombre de una VPN existente.");
        if (user != null && !user.isEmpty() && !text(user, Ras.NAME_CHARS) || password != null && password.length() > Ras.NAME_CHARS)
            return invalid("El usuario y la contraseña admiten hasta 256 caracteres.");
        try {
            VpnEntry entry = entry(name);
            if (entry == null) return ControlResult.failed(Ras.ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "No existe la VPN " + name + '.');
            if (entry.status() == VpnEntry.Status.CONNECTED) return ControlResult.done("La VPN ya estaba conectada.");
            LOGGER.info(IT, "VPN connect requested for {} with {} credentials", entry.name(), user == null || user.isEmpty() ? "saved" : "given");
            int rc = Ras.dial(entry.phonebook(), entry.name(), user, password, null, DIAL_TIMEOUT_MS);
            return logged("VPN connect", rc == 0 ? ControlResult.done("VPN conectada.") : rc == Ras.ERROR_TIMEOUT
                    ? ControlResult.failed(rc, "La VPN no respondió en 90 s y se canceló el intento.")
                    : rc == Ras.CUSTOM_DIAL_REFUSED ? ControlResult.failed(rc, "La VPN usa un marcador personalizado de otro programa: "
                    + "conéctala desde la configuración de Windows.")
                    : ControlResult.failed(rc, "No se pudo conectar la VPN: " + Ras.errorText(rc)));
        } catch (IOException e) {
            return logged("VPN connect", failed("conectar la VPN", e));
        }
    }

    /** Desconecta la VPN de esa entrada (y solo de su agenda) y espera a que Windows cierre la conexión. */
    public static ControlResult vpnDisconnect(String name) {
        if (!text(name, Ras.NAME_CHARS)) return invalid("Indica el nombre de una VPN.");
        try {
            VpnEntry entry = entry(name);
            if (entry == null) return ControlResult.failed(Ras.ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "No existe la VPN " + name + '.');
            LOGGER.info(IT, "VPN disconnect requested for {}", entry.name());
            int rc = Ras.hangUp(entry.phonebook(), entry.name(), HANG_UP_TIMEOUT_MS);
            return logged("VPN disconnect", rc == 0 ? ControlResult.done("VPN desconectada.") : rc == Ras.ERROR_CANNOT_FIND_PHONEBOOK_ENTRY
                    ? ControlResult.failed(rc, "La VPN no está conectada.") : rc == Ras.ERROR_TIMEOUT
                    ? ControlResult.failed(rc, "Windows no cerró la VPN a tiempo.") : ControlResult.failed(rc, "No se pudo desconectar la VPN: "
                    + Ras.errorText(rc)));
        } catch (IOException e) {
            return logged("VPN disconnect", failed("desconectar la VPN", e));
        }
    }

    /**
     * Crea una VPN para todos los usuarios (IKEv2 con EAP-MSCHAPv2, SSTP, L2TP/IPsec o PPTP con MS-CHAP v2) y guarda sus
     * credenciales opcionales. La clave precompartida solo aplica a L2TP. Si Windows no guarda las credenciales, la
     * entrada se borra.
     */
    public static ControlResult vpnAdd(String name, String server, VpnEntry.Protocol protocol, String user, String password,
                                       String presharedKey) {
        if (!text(name, Ras.NAME_CHARS)) return invalid("El nombre de la VPN admite de 1 a 256 caracteres sin caracteres de control.");
        if (server == null || !HOST.matcher(server).matches()) return invalid("El servidor debe ser un nombre de host o una IP de hasta 128 caracteres.");
        if (protocol == null || protocol == VpnEntry.Protocol.AUTOMATIC || protocol == VpnEntry.Protocol.OTHER)
            return invalid("Elige el protocolo: IKEv2, SSTP, L2TP o PPTP.");
        boolean psk = presharedKey != null && !presharedKey.isEmpty();
        if (psk && protocol != VpnEntry.Protocol.L2TP) return invalid("La clave precompartida solo aplica a L2TP/IPsec.");
        if (psk && !text(presharedKey, Ras.NAME_CHARS) || user != null && !user.isEmpty() && !text(user, Ras.NAME_CHARS)
                || password != null && password.length() > Ras.NAME_CHARS)
            return invalid("El usuario, la contraseña y la clave precompartida admiten hasta 256 caracteres.");
        if (!Privilege.elevated()) return denied();
        String phonebook = Ras.allUsersPhonebook();
        if (phonebook == null) return ControlResult.failed(ERROR_NOT_FOUND, "Windows no resolvió la carpeta ProgramData.");
        try {
            if (entry(name) != null) return invalid("Ya existe una VPN llamada " + name + '.');
            int rc = Ras.validate(phonebook, name);
            if (rc == Ras.ERROR_ALREADY_EXISTS) return invalid("Ya existe una VPN llamada " + name + '.');
            if (rc != 0) return invalid("Windows no acepta ese nombre de VPN.");
            // EL PROCESO ELEVADO SOLO CREA LA CARPETA DE LA AGENDA SI NINGUNA CARPETA EXISTENTE DEL CAMINO ES UN ENLACE O UNA
            // UNION: ASI LA AGENDA DE TODOS LOS USUARIOS NUNCA TERMINA EN UNA CARPETA QUE CONTROLE OTRO USUARIO
            Path folder = Path.of(phonebook).getParent();
            for (Path step = folder; step != null; step = step.getParent()) {
                if (!Files.exists(step, LinkOption.NOFOLLOW_LINKS)) continue;
                BasicFileAttributes attributes = Files.readAttributes(step, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (attributes.isSymbolicLink() || attributes.isOther() || !attributes.isDirectory())
                    return logged("VPN add", ControlResult.failed(ERROR_ACCESS_DENIED, "La carpeta de la agenda de VPN (" + step
                            + ") es un enlace: no se creó la VPN."));
            }
            Files.createDirectories(folder);
            LOGGER.info(IT, "VPN add requested: {} to {} over {} (pre-shared key {})", name, server, protocol, psk);
            rc = Ras.add(phonebook, name, server, protocol, psk);
            if (rc != 0) return logged("VPN add", ControlResult.failed(rc, "Windows no creó la VPN: " + Ras.errorText(rc)));
            rc = Ras.credentials(phonebook, name, user, password, null, presharedKey);
            if (rc != 0) {
                Ras.delete(phonebook, name);
                return logged("VPN add", ControlResult.failed(rc, "Windows no guardó las credenciales y la VPN se descartó: " + Ras.errorText(rc)));
            }
            return logged("VPN add", ControlResult.done("VPN creada para todos los usuarios."));
        } catch (IOException e) {
            return logged("VPN add", failed("crear la VPN", e));
        }
    }

    /** Borra una VPN de su agenda, colgándola antes si está conectada. */
    public static ControlResult vpnDelete(String name) {
        if (!text(name, Ras.NAME_CHARS)) return invalid("Indica el nombre de una VPN existente.");
        try {
            VpnEntry entry = entry(name);
            if (entry == null) return ControlResult.failed(Ras.ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "No existe la VPN " + name + '.');
            if (entry.allUsers() && !Privilege.elevated()) return denied();
            LOGGER.info(IT, "VPN delete requested for {}", entry.name());
            if (entry.status() != VpnEntry.Status.DISCONNECTED) Ras.hangUp(entry.phonebook(), entry.name(), HANG_UP_TIMEOUT_MS);
            int rc = Ras.delete(entry.phonebook(), entry.name());
            return logged("VPN delete", rc == 0 ? ControlResult.done("VPN borrada.") : ControlResult.failed(rc, "No se pudo borrar la VPN: "
                    + Ras.errorText(rc)));
        } catch (IOException e) {
            return logged("VPN delete", failed("borrar la VPN", e));
        }
    }

    /** Estado del punto de acceso móvil. Sin disponibilidad explica el motivo. */
    public static HotspotState hotspot() throws IOException {
        return Hotspot.state();
    }

    /** Enciende el punto de acceso móvil y espera la confirmación de Windows. */
    public static ControlResult hotspotStart() {
        return tether(true);
    }

    /** Apaga el punto de acceso móvil y espera la confirmación de Windows. */
    public static ControlResult hotspotStop() {
        return tether(false);
    }

    /** Cambia el SSID y la contraseña del punto de acceso móvil (null conserva el valor actual). */
    public static ControlResult hotspotConfigure(String ssid, String passphrase) {
        if (ssid == null && passphrase == null) return invalid("Indica el nuevo SSID, la nueva contraseña o ambos.");
        if (ssid != null && (ssid.isEmpty() || ssid.getBytes(StandardCharsets.UTF_8).length > SSID_BYTES || CONTROL.matcher(ssid).find()))
            return invalid("El SSID debe tener de 1 a 32 bytes y ningún carácter de control.");
        if (passphrase != null && !PASSPHRASE.matcher(passphrase).matches())
            return invalid("La contraseña del punto de acceso debe tener de 8 a 63 caracteres ASCII imprimibles.");
        try {
            LOGGER.info(IT, "Hotspot configure requested (SSID {}, passphrase {})", ssid == null ? "kept" : ssid, passphrase == null ? "kept" : "changed");
            Hotspot.configure(ssid, passphrase);
            return logged("Hotspot configure", ControlResult.done("Punto de acceso configurado. Los cambios aplican al encenderlo."));
        } catch (IOException e) {
            return logged("Hotspot configure", failed("configurar el punto de acceso", e));
        }
    }

    /** Igual que {@link #proxy(boolean, String, String, String, boolean)} aceptando solo un script PAC por https. */

    /**
     * Fija el proxy WinINet del usuario: autodetección (WPAD), script PAC y servidor manual con excepciones se combinan
     * como en Windows. Sin ninguno la conexión queda directa. El servidor y el PAC anteriores se conservan si no se pasan.
     * Un PAC por http solo se acepta con {@code plainPac}, que únicamente fija la confirmación del usuario: cualquiera en el
     * camino puede cambiarlo y decidir el proxy de todo el tráfico.
     */
    public static ControlResult proxy(boolean autoDetect, String pacUrl, String server, String bypass, boolean plainPac) {
        String pac = blank(pacUrl) ? null : pacUrl.strip(), manual = blank(server) ? null : server.strip();
        if (pac != null) {
            try {
                URI uri = new URI(pac);
                boolean https = "https".equalsIgnoreCase(uri.getScheme());
                if (pac.length() > URL_CHARS || uri.getHost() == null || uri.getUserInfo() != null || !https && !"http".equalsIgnoreCase(uri.getScheme()))
                    return invalid("El script PAC debe ser una URL http o https.");
                if (!https && !plainPac) return ControlResult.failed(UNCONFIRMED, "El script PAC por http lo puede alterar cualquiera en la "
                        + "red. Usa https o confirma que quieres usarlo así.");
            } catch (URISyntaxException e) {
                return invalid("El script PAC debe ser una URL http o https.");
            }
        }
        if (manual != null && (manual.length() > PROXY_CHARS || !PROXY.matcher(manual).matches()))
            return invalid("El servidor proxy debe ser host:puerto o una lista protocolo=host:puerto separada por punto y coma.");
        if (bypass != null && (bypass.length() > BYPASS_CHARS || CONTROL.matcher(bypass).find()))
            return invalid("La lista de excepciones admite hasta 4096 caracteres sin caracteres de control.");
        if (!WinInet.available()) return ControlResult.failed(UNCONFIRMED, "WinINet no está disponible en este sistema.");
        int flags = WinInet.DIRECT | (manual != null ? WinInet.PROXY : 0) | (pac != null ? WinInet.AUTO_PROXY_URL : 0)
                | (autoDetect ? WinInet.AUTO_DETECT : 0);
        LOGGER.info(IT, "Proxy change requested (auto-detect {}, PAC {}, server {})", autoDetect, pac != null, manual);
        int rc = WinInet.proxy(flags, manual, manual == null ? null : Objects.requireNonNullElse(bypass, "").strip(), pac);
        if (rc != 0) return logged("Proxy", failed("cambiar el proxy", rc));
        // WININET REFLEJA EL CAMBIO EN EL REGISTRO DEL USUARIO. UNA DIRECTIVA DE GRUPO PUEDE IMPEDIRLO EN SILENCIO
        Integer enabled = Registry.dword(Registry.HKCU, INET, "ProxyEnable");
        boolean applied = (enabled != null && enabled != 0) == (manual != null)
                && (manual == null || manual.equalsIgnoreCase(Registry.sz(Registry.HKCU, INET, "ProxyServer")))
                && (pac == null || pac.equalsIgnoreCase(Registry.sz(Registry.HKCU, INET, "AutoConfigURL")));
        return logged("Proxy", applied ? ControlResult.done(manual == null && pac == null && !autoDetect ? "Conexión directa, sin proxy."
                : "Proxy actualizado.") : ControlResult.failed(UNCONFIRMED, "Windows aceptó el cambio pero no lo aplicó (¿directiva de grupo?)."));
    }

    /** Perfiles de conexión con su categoría de privacidad y conectividad. */
    public static List<NetProfile> netProfiles() throws IOException {
        return NetAdapters.profiles();
    }

    /** Cambia la red de la interfaz a privada o pública. Las redes de dominio las decide Windows. */
    public static ControlResult netCategory(int ifIndex, boolean privateNetwork) {
        if (ifIndex <= 0) return invalid("Indica el índice de una interfaz conectada.");
        if (!Privilege.elevated()) return denied();
        try {
            NetProfile profile = null;
            for (NetProfile candidate: NetAdapters.profiles()) if (candidate.ifIndex() == ifIndex) profile = candidate;
            if (profile == null) return ControlResult.failed(ERROR_NOT_FOUND, "La interfaz " + ifIndex + " no tiene un perfil de red activo.");
            if (profile.category() == NetProfile.Category.DOMAIN)
                return invalid("La red pertenece a un dominio: Windows decide su categoría.");
            NetProfile.Category wanted = privateNetwork ? NetProfile.Category.PRIVATE : NetProfile.Category.PUBLIC;
            String label = privateNetwork ? "privada" : "pública";
            if (profile.category() == wanted) return ControlResult.done("La red ya era " + label + '.');
            LOGGER.info(IT, "Network category change requested for {} on {} to {}", profile.name(), ifIndex, wanted);
            int rc = NetAdapters.category(ifIndex, privateNetwork);
            return logged("Network category", rc == 0 ? ControlResult.done("La red " + profile.name() + " ahora es " + label + '.')
                    : failed("cambiar la categoría de la red", rc));
        } catch (IOException e) {
            return logged("Network category", failed("cambiar la categoría de la red", e));
        }
    }

    /** Componentes enlazados al adaptador (protocolos, clientes y servicios) con su estado. */
    public static List<AdapterBinding> bindings(int ifIndex) throws IOException {
        Iphlp.Identity identity = ifIndex > 0 ? Iphlp.identity(ifIndex) : null;
        if (identity == null) throw new IOException("No existe el adaptador con índice " + ifIndex + '.');
        return NetAdapters.bindings(identity.alias());
    }

    /**
     * Habilita o deshabilita un componente enlazado del adaptador (ms_tcpip6 es IPv6). Quitar IPv4, IPv6, el conmutador
     * virtual de Hyper-V (vms_pp) o el puente (ms_bridge) del adaptador que sostiene la única salida a la red exige force.
     */
    public static ControlResult binding(int ifIndex, String componentId, boolean enabled, boolean force) {
        if (componentId == null || !COMPONENT.matcher(componentId).matches()) return invalid("El componente debe ser un identificador como ms_tcpip6.");
        if (!Privilege.elevated()) return denied();
        Iphlp.Identity identity = ifIndex > 0 ? Iphlp.identity(ifIndex) : null;
        if (identity == null) return ControlResult.failed(ERROR_NOT_FOUND, "No existe el adaptador con índice " + ifIndex + '.');
        if (!enabled && !force && CARRIERS.contains(componentId.toLowerCase(Locale.ROOT)) && soleUplink(ifIndex))
            return invalid("Este adaptador sostiene la única salida a la red: quitarle " + componentId + " corta la conexión. "
                    + "Usa force para hacerlo igualmente.");
        LOGGER.info(IT, "Binding {} {} requested on {} ({})", componentId, enabled ? "enable" : "disable", ifIndex, identity.alias());
        int rc = NetAdapters.binding(identity.alias(), componentId.toLowerCase(Locale.ROOT), enabled);
        return logged("Binding", rc == 0 ? ControlResult.done((enabled ? "Habilitado " : "Deshabilitado ") + componentId + " en "
                + identity.alias() + '.') : rc == ERROR_NOT_FOUND ? ControlResult.failed(rc, "El adaptador no tiene el componente "
                + componentId + '.') : failed("cambiar el componente " + componentId, rc));
    }

    /** Habilita, deshabilita o reinicia el adaptador. Deshabilitar el único adaptador con salida a la red exige force. */
    public static ControlResult adapter(int ifIndex, NetAdapters.Action action, boolean force) {
        if (ifIndex <= 0 || action == null) return invalid("Indica el índice del adaptador y la acción.");
        if (!Privilege.elevated()) return denied();
        if (action == NetAdapters.Action.DISABLE && !force && soleUplink(ifIndex))
            return invalid("Este adaptador sostiene la única salida a la red: deshabilitarlo corta la conexión. Usa force para hacerlo igualmente.");
        Iphlp.Identity identity = Iphlp.identity(ifIndex);
        LOGGER.info(IT, "Adapter {} requested on {} ({})", action, ifIndex, identity == null ? "?" : identity.alias());
        int rc = NetAdapters.adapter(ifIndex, identity == null ? null : identity.guid(), action);
        String verb = switch (action) {
            case ENABLE -> "habilitar";
            case DISABLE -> "deshabilitar";
            case RESTART -> "reiniciar";
        };
        return logged("Adapter " + action, rc == 0 ? ControlResult.done("Adaptador " + (identity == null ? ifIndex : identity.alias())
                + (action == NetAdapters.Action.RESTART ? " reiniciado." : action == NetAdapters.Action.ENABLE ? " habilitado." : " deshabilitado."))
                : rc == ERROR_NOT_FOUND ? ControlResult.failed(rc, "No existe el adaptador con índice " + ifIndex + '.') : failed(verb + " el adaptador", rc));
    }

    // CONFIRMA UNA PETICION DE WlanConnect: EXITO AL ASOCIARSE CON ESE SSID O PERFIL, FALLO SI TRAS VERLA AVANZAR LA
    // INTERFAZ VUELVE A DESCONECTADA, Y PLAZO SI NADA CAMBIA
    private static ControlResult confirm(String guid, String ssid, String profile) throws IOException {
        long deadline = System.nanoTime() + CONNECT_TIMEOUT_MS * 1_000_000;
        boolean progress = false;
        try {
            while (System.nanoTime() < deadline) {
                Wifi.Association association = Wifi.association(guid);
                switch (association.state()) {
                    case CONNECTED -> {
                        if ((ssid == null || ssid.equals(association.ssid())) && (profile == null || profile.equalsIgnoreCase(association.profile())))
                            return ControlResult.done("Conectado a " + association.ssid() + '.');
                    }
                    case ASSOCIATING, DISCOVERING, AUTHENTICATING -> progress = true;
                    case DISCONNECTED -> {
                        if (progress) return ControlResult.failed(UNCONFIRMED, "Windows no pudo conectarse a la red: revisa la contraseña y la señal.");
                    }
                    default -> {}
                }
                Thread.sleep(POLL_MS);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return ControlResult.failed(UNCONFIRMED, "Operación cancelada.");
        }
        return ControlResult.failed(ERROR_TIMEOUT, "Windows no confirmó la conexión en " + CONNECT_TIMEOUT_MS / 1_000 + " s.");
    }

    // HABILITA O DESHABILITA EL SERVICIO NAP Y OBSERVA EL ADAPTADOR PAN. E_INVALIDARG SIGNIFICA QUE YA ESTABA EN ESE ESTADO
    private static ControlResult pan(String address, boolean connect) {
        try {
            Bluetooth.parse(address);
        } catch (IllegalArgumentException e) {
            return invalid("La dirección Bluetooth debe tener la forma XX:XX:XX:XX:XX:XX.");
        }
        if (!Privilege.elevated()) return denied();
        LOGGER.info(IT, "PAN {} requested for {}", connect ? "connect" : "disconnect", address);
        int rc = Bluetooth.nap(address, connect);
        if (rc == ERROR_NOT_FOUND) return logged("PAN", ControlResult.failed(rc, "El dispositivo no está emparejado con este equipo."));
        if (rc != 0 && rc != E_INVALIDARG) return logged("PAN", failed(connect ? "habilitar el servicio NAP" : "deshabilitar el servicio NAP", rc));
        try {
            // MIB_IF_ROW2 BASTA PARA VER EL ENLACE EN MICROSEGUNDOS Y SIN COM. WMI SOLO EXPLICA AL FINAL POR QUE NO SUBIO
            long deadline = System.nanoTime() + PAN_TIMEOUT_MS * 1_000_000;
            while (true) {
                boolean linked = false;
                for (Iphlp.IfStats row: Iphlp.ifStats()) linked |= row.physicalMediumType() == MEDIUM_BLUETOOTH && row.connected();
                if (linked == connect) return logged("PAN", ControlResult.done(connect ? "Red de área personal Bluetooth conectada."
                        : "Red de área personal Bluetooth cerrada."));
                if (System.nanoTime() >= deadline) break;
                Thread.sleep(PAN_POLL_MS);
            }
            List<BluetoothPan.Link> links = NetAdapters.panLinks();
            boolean disabled = !links.isEmpty();
            for (BluetoothPan.Link link: links) disabled &= !link.enabled();
            String state = rc == E_INVALIDARG ? "El servicio NAP ya estaba " + (connect ? "habilitado" : "deshabilitado")
                    : "El servicio NAP quedó " + (connect ? "habilitado" : "deshabilitado");
            return logged("PAN", ControlResult.failed(UNCONFIRMED, !connect ? state + ", pero el adaptador PAN sigue conectado."
                    : links.isEmpty() ? state + ", pero Windows no creó un adaptador PAN."
                    : disabled ? state + ", pero el adaptador PAN de Windows está deshabilitado: habilítalo primero."
                    : state + ", pero Windows no levantó el enlace: activa el anclaje Bluetooth en el teléfono o usa 'Unirse a una red de área personal'."));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return ControlResult.failed(UNCONFIRMED, "Operación cancelada.");
        } catch (IOException e) {
            return logged("PAN", failed("comprobar el adaptador PAN", e));
        }
    }

    private static ControlResult tether(boolean start) {
        try {
            LOGGER.info(IT, "Hotspot {} requested", start ? "start" : "stop");
            Hotspot.Outcome outcome = start ? Hotspot.start() : Hotspot.stop();
            if (outcome.ok()) return logged("Hotspot", ControlResult.done(outcome.status() == Hotspot.ALREADY_ON
                    ? "El punto de acceso ya estaba encendido." : start ? "Punto de acceso encendido." : "Punto de acceso apagado."));
            String detail = switch (outcome.status()) {
                case 2 -> "la banda ancha móvil está apagada.";
                case 3 -> "el Wi-Fi está apagado.";
                case 4, 5 -> "el operador no autorizó compartir la conexión.";
                case 6 -> "Windows ya está cambiando el punto de acceso.";
                case 7 -> "el Bluetooth está apagado.";
                case 8 -> "la conexión de origen tiene conectividad limitada.";
                case 10 -> "una restricción de radio lo impide.";
                case 11 -> "hay interferencia en la banda elegida.";
                default -> "Windows no indicó el motivo.";
            };
            return logged("Hotspot", ControlResult.failed(outcome.status(), "No se pudo " + (start ? "encender" : "apagar")
                    + " el punto de acceso: " + detail + (outcome.message().isBlank() ? "" : ' ' + outcome.message())));
        } catch (IOException e) {
            return logged("Hotspot", failed(start ? "encender el punto de acceso" : "apagar el punto de acceso", e));
        }
    }

    // GUID DE LA INTERFAZ PEDIDA O, SIN ELLA, DE LA PRIMERA INTERFAZ WLAN
    private static String wlan(String guid) throws IOException {
        if (guid != null && !guid.isBlank()) {
            if (!GUID.matcher(guid.strip()).matches()) throw new IllegalArgumentException("El GUID de la interfaz Wi-Fi no es válido.");
            return guid.strip();
        }
        List<WifiInterface> interfaces = Wifi.interfaces();
        if (interfaces.isEmpty()) throw new IOException("El equipo no tiene un adaptador Wi-Fi.");
        return interfaces.getFirst().guid();
    }

    // RED DEL BARRIDO CON ESE SSID, PREFIRIENDO LA FILA QUE YA TIENE PERFIL. null SI NO APARECE
    private static WifiNetwork network(List<WifiNetwork> networks, String ssid) {
        WifiNetwork found = null;
        for (WifiNetwork network: networks)
            if (network.ssid().equals(ssid) && (found == null || found.profile().isEmpty())) found = network;
        return found;
    }

    private static VpnEntry entry(String name) throws IOException {
        for (VpnEntry entry: Ras.entries()) if (entry.name().equalsIgnoreCase(name)) return entry;
        return null;
    }

    // DATOS DE LA CADENA DE TRANSPORTE DEL ADAPTADOR: EXTREMOS LOCALES DE LOS TUNELES RAS Y SI ES MIEMBRO DE UN CONMUTADOR
    // HYPER-V O DE UN PUENTE. SIN LEER SUS ENLACES SE SUPONE MIEMBRO: PEDIR force DE MAS ES MEJOR QUE CORTAR LA RED
    private static boolean soleUplink(int ifIndex) {
        List<Adapter> adapters = Iphlp.adapters();
        Adapter target = null;
        for (Adapter adapter: adapters) if (adapter.ifIndex() == ifIndex || adapter.ipv6IfIndex() == ifIndex) target = adapter;
        if (target == null) return false;
        List<Ip> tunnels = new ArrayList<>();
        for (Ras.Connection connection: Ras.connections()) if (connection.localEndpoint() != null) tunnels.add(connection.localEndpoint());
        boolean switched = false;
        try {
            for (AdapterBinding binding: NetAdapters.bindings(target.friendly()))
                switched |= binding.enabled() && SWITCHES.contains(binding.componentId().toLowerCase(Locale.ROOT));
        } catch (IOException unreadable) {
            LOGGER.debug(IT, "Bindings of {} unreadable, assuming a virtual switch member", target.friendly(), unreadable);
            switched = true;
        }
        return soleUplink(target, adapters, tunnels, switched);
    }

    // EL OBJETIVO SOSTIENE LA UNICA SALIDA SI ES UNA (ACTIVO CON PUERTA DE ENLACE) O LLEVA UNA (EXTREMO LOCAL DE UN TUNEL
    // RAS, vEthernet O PUENTE DE SU CONMUTADOR) Y FUERA DE ESA CADENA NO QUEDA OTRA SALIDA. UN TUNEL NUNCA CUENTA COMO SALIDA
    // PROPIA: SIEMPRE VIAJA SOBRE OTRO ADAPTADOR. adapters INCLUYE AL OBJETIVO. PURA PARA PROBARLA SIN RED
    static boolean soleUplink(Adapter target, List<Adapter> adapters, List<Ip> tunnelEndpoints, boolean switched) {
        boolean carries = false, survivor = false;
        for (Ip endpoint: tunnelEndpoints)
            for (AssignedIp assigned: endpoint.v6() ? target.unicastV6() : target.unicastV4()) carries |= assigned.ip().same(endpoint);
        for (Adapter adapter: adapters) {
            boolean uplink = adapter.up() && adapter.category() != Adapter.Category.LOOPBACK
                    && (adapter.gatewayV4() != null || adapter.gatewayV6() != null);
            if (adapter.ifIndex() == target.ifIndex()) carries |= uplink;
            else if (uplink && adapter.category() != Adapter.Category.TUNNEL) {
                // UN vEthernet DE HYPER-V O UN PUENTE SALEN POR LOS ADAPTADORES FISICOS DE SU CONMUTADOR
                boolean rides = adapter.ifType() == IF_BRIDGE || adapter.description().toLowerCase(Locale.ROOT).contains("hyper-v virtual ethernet");
                if (switched && rides) carries = true;
                else survivor = true;
            }
        }
        return carries && !survivor;
    }

    private static ControlResult logged(String action, ControlResult result) {
        LOGGER.info(IT, "{} finished: ok={} code={}", action, result.ok(), result.code());
        return result;
    }

    // UTILITY

    private static ControlResult failed(String action, int code) {
        return ControlResult.failed(code, "No se pudo " + action + ": " + Win32Exception.text(code));
    }

    private static ControlResult failed(String action, Exception e) {
        return ControlResult.failed(e instanceof Win32Exception native32 ? native32.code() : UNCONFIRMED, "No se pudo " + action + ": " + e.getMessage());
    }

    private static ControlResult invalid(String message) {
        return ControlResult.failed(ERROR_INVALID_PARAMETER, message);
    }

    private static ControlResult denied() {
        return ControlResult.failed(ERROR_ACCESS_DENIED, ADMIN);
    }

    private static boolean text(String value, int chars) {
        return value != null && !value.isBlank() && value.length() <= chars && !CONTROL.matcher(value).find();
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
