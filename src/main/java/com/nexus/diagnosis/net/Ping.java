package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * Sonda de latencia por ICMP nativo ({@link IcmpEcho}, iphlpapi) sin privilegios. Si el binding nativo
 * no carga, degrada a tiempo de conexion TCP:443 como proxy de alcance para no reportar perdida total.
 */
public final class Ping {
    private static final int TTL = 128;   // TTL ALTO: EL ECO DEBE LLEGAR AL DESTINO, NO EXPIRAR EN RUTA

    private Ping() {}

    // RTT EN ms AL DESTINO YA RESUELTO POR FAMILIA, O -1 SI SE PIERDE EL PAQUETE
    public static double rtt(InetAddress addr, int timeoutMs) {
        if (IcmpEcho.available()) {
            IcmpEcho.Reply r = IcmpEcho.probe(addr, TTL, timeoutMs);
            // SIN ECO DE VUELTA = PERDIDA REAL; NO SE MAQUILLA CON UN TIEMPO TCP COMO HACIA isReachable
            return r.reached() ? r.ms() : -1;
        }
        // SIN ICMP NATIVO: EL TIEMPO DE CONEXION TCP:443 SIRVE DE PROXY DE ALCANCE
        return tcpConnect(addr, 443, timeoutMs);
    }

    private static double tcpConnect(InetAddress addr, int port, int timeoutMs) {
        try (Socket s = new Socket()) {
            long t0 = System.nanoTime();
            s.connect(new InetSocketAddress(addr, port), timeoutMs);
            return (System.nanoTime() - t0) / 1_000_000.0;
        } catch (IOException e) {
            return -1;
        }
    }
}
