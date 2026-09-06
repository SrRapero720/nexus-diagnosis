package com.nexus.diagnosis.net;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Locale;

/**
 * Acciones puntuales y acotadas para equipos ya descubiertos en la LAN.
 */
public final class LanActions {
    private static final int WAKE_PORT = 9;

    private LanActions() {
    }

    public record WakeResult(String mac, String broadcast, boolean sent, String reason) {
    }

    /**
     * Envía un magic packet únicamente al broadcast dirigido de una red IPv4 privada on-link.
     */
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
            return new WakeResult(normalized, destination.getHostAddress(), true, "paquete mágico enviado");
        } catch (IOException e) {
            return new WakeResult(normalized, destination.getHostAddress(), false, "no se pudo enviar el paquete mágico");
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

}
