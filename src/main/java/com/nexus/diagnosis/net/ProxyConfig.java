package com.nexus.diagnosis.net;

import com.nexus.diagnosis.config.Settings;
import com.nexus.diagnosis.win.Registry;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static com.nexus.diagnosis.config.Timing.DNS_TIMEOUT;
import static com.nexus.diagnosis.config.Timing.HTTP_TIMEOUT;

/**
 * Configuracion de proxy del sistema leida solo del registro via {@link Registry}, sin lanzar procesos:
 * el proxy per-user de WinINET, el proxy machine-wide de WinHTTP (blob binario reverse-engineered), el bit de
 * auto-deteccion WPAD (leido del blob DefaultConnectionSettings, no del valor suelto AutoDetect) y si el nombre
 * {@code wpad.<sufijo>} resuelve. Si hay una URL PAC la descarga con {@link Http} para reportar alcance y
 * tamano; NUNCA ejecuta el JavaScript del PAC.
 */
public final class ProxyConfig {
    private static final Marker IT = MarkerManager.getMarker(ProxyConfig.class.getSimpleName());

    private static final String INET = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    private static final String INET_CONN = INET + "\\Connections";
    // FLAGS EN EL BLOB DE CONEXION: 0x02 PROXY MANUAL, 0x08 AUTO-DETECT (WPAD). EL DWORD DE FLAGS ESTA @8
    private static final int OFF_FLAGS = 8, FLAG_PROXY = 0x02, FLAG_AUTODETECT = 0x08;

    private ProxyConfig() {
    }

    /**
     * Configuracion de un origen de proxy (WinINET o WinHTTP): si esta activo, el servidor, el bypass, el PAC y WPAD.
     */
    public record Proxy(String source, boolean enabled, String server, String bypass, String pacUrl,
                        boolean autoDetect) {
    }

    /**
     * Estado de proxy del sistema: los origenes, si {@code wpad.<sufijo>} resuelve y el sondeo del PAC (o vacio).
     */
    public record ProxyState(List<Proxy> configs, boolean wpadResolves, String pacProbe) {
    }

    // FOTO COMPLETA: WinINET (HKCU) + WinHTTP (HKLM) + WPAD + SONDEO DEL PAC. BLOQUEA POR DNS/HTTP: FUERA DEL HILO FX
    public static ProxyState capture() {
        List<Proxy> configs = new ArrayList<>();

        // WININET PER-USER: ProxyEnable ES AUTORITATIVO PARA EL PROXY MANUAL; EL WPAD SALE DEL BLOB DE CONEXION
        Integer proxyEnable = Registry.dword(Registry.HKCU, INET, "ProxyEnable");
        String server = Registry.sz(Registry.HKCU, INET, "ProxyServer");
        String bypass = Registry.sz(Registry.HKCU, INET, "ProxyOverride");
        String pacUrl = blankToNull(Registry.sz(Registry.HKCU, INET, "AutoConfigURL"));
        byte[] conn = Registry.bytes(Registry.HKCU, INET_CONN, "DefaultConnectionSettings");
        configs.add(new Proxy("WinINET", proxyEnable != null && proxyEnable != 0, nz(server), nz(bypass),
                pacUrl, connectionAutoDetect(conn)));

        // WINHTTP MACHINE-WIDE: BLOB BINARIO NO DOCUMENTADO, PARSEADO DEFENSIVAMENTE Y VALIDADO CONTRA netsh
        configs.add(parseWinHttp(Registry.bytes(Registry.HKLM, INET_CONN, "WinHttpSettings")));

        // WPAD: wpad.<sufijo> DEL ADAPTADOR ACTIVO POR SU PRIMER RESOLVER; QUE RESUELVA YA ES REPORTABLE
        boolean wpad = false;
        AdapterFacts.Nic primary = AdapterFacts.capture().primary();
        if (primary != null && primary.dnsSuffix() != null && !primary.dnsSuffix().isBlank() && !primary.dnsV4().isEmpty()) {
            String name = "wpad." + primary.dnsSuffix();
            DnsCheck.Result r = DnsCheck.query(primary.dnsV4().get(0), name, "A", Settings.get().timing(DNS_TIMEOUT));
            wpad = r.status() == DnsCheck.Status.OK && !r.answers().isEmpty();
            if (wpad) LOGGER.info(IT, "WPAD name {} resolves to {} (hijack vector)", name, r.answers());
        }

        String pacProbe = pacUrl == null ? "" : probePac(pacUrl);
        LOGGER.info(IT, "Proxy: {} configs, wpadResolves={}, pac={}", configs.size(), wpad,
                pacUrl == null ? "none" : pacProbe);
        return new ProxyState(configs, wpad, pacProbe);
    }

    // ===================== PARSERS PUROS (PROBADOS CONTRA netsh Y BYTES A MANO) =====================

    // WinHttpSettings: @0 version, @4 counter, @8 flags, @12 proxyLen+ANSI, LUEGO bypassLen+ANSI. DEFENSIVO ANTE FORMAS RARAS
    static Proxy parseWinHttp(byte[] blob) {
        if (blob == null || blob.length < 12) return new Proxy("WinHTTP", false, "", "", null, false);
        int flags = le32(blob, OFF_FLAGS);
        boolean autoDetect = (flags & FLAG_AUTODETECT) != 0;
        String server = "", bypass = "";
        int pos = 12;
        if (pos + 4 <= blob.length) {
            int len = le32(blob, pos);
            pos += 4;
            if (len >= 0 && len <= blob.length - pos) {
                server = new String(blob, pos, len, StandardCharsets.ISO_8859_1);
                pos += len;
            } else {
                pos = blob.length;   // FORMA INESPERADA: SE DEVUELVE LO PARCIAL EN VEZ DE LANZAR
            }
        }
        if (pos + 4 <= blob.length) {
            int len = le32(blob, pos);
            pos += 4;
            if (len >= 0 && len <= blob.length - pos) bypass = new String(blob, pos, len, StandardCharsets.ISO_8859_1);
        }
        boolean enabled = (flags & FLAG_PROXY) != 0 || !server.isBlank();
        return new Proxy("WinHTTP", enabled, server, bypass, null, autoDetect);
    }

    // AUTO-DETECT (WPAD) DEL BLOB DefaultConnectionSettings: EL BIT 0x08 DEL DWORD DE FLAGS @8, AUTORITATIVO
    static boolean connectionAutoDetect(byte[] blob) {
        if (blob == null || blob.length < OFF_FLAGS + 4) return false;
        return (le32(blob, OFF_FLAGS) & FLAG_AUTODETECT) != 0;
    }

    // ===================== HELPERS =====================

    // DESCARGA EL PAC PARA REPORTAR ALCANCE Y TAMANO; NO EJECUTA SU JAVASCRIPT
    private static String probePac(String pacUrl) {
        try {
            HttpRequest req = Http.request(pacUrl.trim())
                    .timeout(Duration.ofMillis(Settings.get().millis(HTTP_TIMEOUT))).GET().build();
            HttpResponse<byte[]> resp = Http.http().send(req, HttpResponse.BodyHandlers.ofByteArray());
            return "alcanzable: HTTP " + resp.statusCode() + ", " + resp.body().length + " bytes";
        } catch (Exception e) {
            return "no alcanzable: " + e.getClass().getSimpleName();
        }
    }

    private static int le32(byte[] b, int off) {
        if (off < 0 || off + 4 > b.length) return 0;
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8) | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
