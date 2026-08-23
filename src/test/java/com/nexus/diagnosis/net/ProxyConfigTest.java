package com.nexus.diagnosis.net;

import com.nexus.diagnosis.TestShell;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import com.nexus.diagnosis.win.Registry;

/**
 * Pruebas de la configuracion de proxy: el ProxyEnable de WinINET se cruza contra Get-ItemProperty, el parser
 * del blob WinHttpSettings se valida contra netsh y con bytes armados a mano, y el decode del bit de
 * auto-deteccion (WPAD) del blob DefaultConnectionSettings se prueba con un arreglo de bytes hecho a mano.
 */
class ProxyConfigTest {

    private static final String INET = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    private static final String INET_CONN = INET + "\\Connections";

    @Test
    void winInetProxyEnableMatchesRegistry() {
        assumeTrue(Registry.available(), "advapi32 registry binding unavailable");
        ProxyConfig.Proxy wininet = find(ProxyConfig.capture(), "WinINET");
        String ps = TestShell.ps("(Get-ItemProperty 'HKCU:\\" + INET + "').ProxyEnable").trim();
        long v = TestShell.firstLong(ps);
        assumeTrue(v >= 0, "PowerShell reported no ProxyEnable value");
        assertEquals(v == 1, wininet.enabled(), "WinINET enabled must match HKCU ProxyEnable");
    }

    @Test
    void winHttpParserAgreesWithNetsh() {
        assumeTrue(Registry.available(), "advapi32 registry binding unavailable");
        byte[] blob = Registry.bytes(Registry.HKLM, INET_CONN, "WinHttpSettings");
        assumeTrue(blob != null, "no WinHttpSettings value present");
        ProxyConfig.Proxy p = ProxyConfig.parseWinHttp(blob);
        String netsh = TestShell.ps("netsh winhttp show proxy").toLowerCase();
        assumeTrue(!netsh.isBlank(), "netsh reported nothing");
        if (!p.enabled()) {
            // SIN PROXY: netsh DEBE INDICAR ACCESO DIRECTO (LOCALIZADO: "directo"/"direct")
            assertTrue(netsh.contains("direct") || netsh.contains("directo"),
                    "netsh must report a direct connection when the parser sees no proxy: " + netsh);
        } else {
            assertTrue(netsh.contains(p.server().toLowerCase()),
                    "netsh must mention the parsed proxy server " + p.server());
        }
    }

    @Test
    void winHttpParserExtractsProxyServerFromHandBuiltBlob() {
        // ver=0x18, counter=0, flags=0x02 (PROXY), proxyLen, "10.0.0.1:8080", bypassLen=0
        String server = "10.0.0.1:8080";
        byte[] name = server.getBytes(StandardCharsets.ISO_8859_1);
        byte[] blob = new byte[12 + 4 + name.length + 4];
        le32(blob, 0, 0x18);
        le32(blob, 4, 0);
        le32(blob, 8, 0x02);
        le32(blob, 12, name.length);
        System.arraycopy(name, 0, blob, 16, name.length);
        le32(blob, 16 + name.length, 0);
        ProxyConfig.Proxy p = ProxyConfig.parseWinHttp(blob);
        assertTrue(p.enabled(), "flags 0x02 must read as enabled");
        assertEquals(server, p.server(), "parser must extract the proxy server string");
    }

    @Test
    void winHttpParserIsDefensiveOnTruncatedBlob() {
        // FORMA CORTA/RARA: DEVUELVE PARCIAL, NUNCA LANZA
        ProxyConfig.Proxy p = ProxyConfig.parseWinHttp(new byte[]{0x18, 0, 0, 0});
        assertFalse(p.enabled());
        assertEquals("", p.server());
    }

    @Test
    void connectionAutoDetectDecodesWpadBit() {
        // BIT 0x08 DEL DWORD DE FLAGS @8 = AUTO-DETECT (WPAD)
        byte[] on = new byte[56];
        le32(on, 0, 0x46);
        le32(on, 8, 0x09);   // DIRECT | AUTODETECT
        assertTrue(ProxyConfig.connectionAutoDetect(on));
        byte[] off = new byte[56];
        le32(off, 8, 0x01);   // SOLO DIRECT
        assertFalse(ProxyConfig.connectionAutoDetect(off));
        assertFalse(ProxyConfig.connectionAutoDetect(new byte[4]), "blob demasiado corto no debe decodificar");
    }

    // ===================== HELPERS =====================

    private static ProxyConfig.Proxy find(ProxyConfig.ProxyState st, String source) {
        for (ProxyConfig.Proxy p: st.configs()) if (source.equals(p.source())) return p;
        throw new IllegalStateException("no proxy config for " + source);
    }

    private static void le32(byte[] b, int off, int v) {
        b[off] = (byte) (v & 0xFF);
        b[off + 1] = (byte) ((v >> 8) & 0xFF);
        b[off + 2] = (byte) ((v >> 16) & 0xFF);
        b[off + 3] = (byte) ((v >> 24) & 0xFF);
    }
}
