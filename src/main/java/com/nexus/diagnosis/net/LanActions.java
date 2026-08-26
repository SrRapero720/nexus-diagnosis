package com.nexus.diagnosis.net;

import com.nexus.diagnosis.win.IcmpEcho;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Inet4Address;
import java.util.Arrays;
import java.util.Locale;

/** Acciones puntuales y acotadas para equipos ya descubiertos en la LAN. */
public final class LanActions {
    private static final int DEFAULT_TIMEOUT_MS = 1_500;
    private static final int MAX_TIMEOUT_MS = 5_000;
    private static final int WAKE_PORT = 9;

    private LanActions() {}

    public record PingResult(String address, boolean reachable, double latencyMs, String reason) {}

    public record WakeResult(String mac, String broadcast, boolean sent, String reason) {}

    /** Sondea un literal IPv4 privado; nunca resuelve nombres ni permite una salida pública accidental. */
    public static PingResult ping(String address, int timeoutMs) {
        InetAddress target = privateV4(address);
        if (!(target instanceof Inet4Address)) return new PingResult(address == null ? "" : address, false, -1,
                "solo se permiten literales IPv4 privadas");
        int timeout = boundedTimeout(timeoutMs);
        try {
            double ms = IcmpEcho.rtt(target, timeout);
            return new PingResult(target.getHostAddress(), ms >= 0, ms,
                    ms >= 0 ? "respondió" : "sin respuesta");
        } catch (RuntimeException e) {
            return new PingResult(target.getHostAddress(), false, -1, "falló la sonda ICMP");
        }
    }

    /** Envía un magic packet únicamente al broadcast dirigido de una red IPv4 privada on-link. */
    public static WakeResult wakeOnLan(String mac, String localAddress, int prefix) {
        String normalized = normalizeMac(mac);
        if (normalized == null) return new WakeResult(mac == null ? "" : mac, "", false, "MAC inválida");
        InetAddress local = privateV4(localAddress);
        if (!(local instanceof Inet4Address) || prefix <= 0 || prefix >= 31)
            return new WakeResult(normalized, "", false, "red IPv4 privada o prefijo inválido");
        String broadcast = IpTools.broadcastOf(local.getHostAddress(), prefix);
        InetAddress destination = privateV4(broadcast);
        if (!(destination instanceof Inet4Address))
            return new WakeResult(normalized, broadcast == null ? "" : broadcast, false, "broadcast fuera de la LAN privada");
        byte[] packet = magicPacket(normalized);
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setBroadcast(true);
            socket.send(new DatagramPacket(packet, packet.length, destination, WAKE_PORT));
            return new WakeResult(normalized, destination.getHostAddress(), true, "magic packet enviado");
        } catch (IOException e) {
            return new WakeResult(normalized, destination.getHostAddress(), false, "no se pudo enviar el magic packet");
        }
    }

    static String normalizeMac(String mac) {
        if (mac == null || !mac.matches("(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}")) return null;
        return mac.toUpperCase(Locale.ROOT);
    }

    private static byte[] magicPacket(String mac) {
        byte[] hardware = new byte[6];
        String[] octets = mac.split(":");
        for (int i = 0; i < hardware.length; i++) hardware[i] = (byte) Integer.parseInt(octets[i], 16);
        byte[] packet = new byte[6 + 16 * hardware.length];
        Arrays.fill(packet, 0, 6, (byte) 0xFF);
        for (int offset = 6; offset < packet.length; offset += hardware.length)
            System.arraycopy(hardware, 0, packet, offset, hardware.length);
        return packet;
    }

    private static InetAddress privateV4(String address) {
        InetAddress parsed = IpTools.parseIp(address);
        return parsed instanceof Inet4Address && IpTools.isPrivate(parsed.getHostAddress()) ? parsed : null;
    }

    private static int boundedTimeout(int timeoutMs) {
        return Math.min(MAX_TIMEOUT_MS, Math.max(100, timeoutMs <= 0 ? DEFAULT_TIMEOUT_MS : timeoutMs));
    }
}
