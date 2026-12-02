package mx.nexus.diagnosis.data;

import java.util.List;

/** Red de área personal Bluetooth: si hay radio, los dispositivos emparejados y los adaptadores PAN de Windows. */
public record BluetoothPan(boolean radio, List<Device> devices, List<Link> links) {
    /**
     * Dispositivo emparejado: nombre, dirección, si está conectado y autenticado, si su caché SDP anuncia el punto de
     * acceso de red (NAP) y si Windows tiene habilitado ese servicio.
     */
    public record Device(String name, String address, boolean connected, boolean authenticated, boolean napOffered,
                         boolean napEnabled) {}

    /** Adaptador PAN de Windows: índice, alias, descripción, si está habilitado y si tiene enlace. */
    public record Link(int ifIndex, String alias, String description, boolean enabled, boolean connected) {}

    public BluetoothPan {
        devices = List.copyOf(devices);
        links = List.copyOf(links);
    }
}
