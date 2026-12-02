package mx.nexus.diagnosis.data;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Equipo de una red: tal como lo observa un sondeo (dirección, MAC, IPv6 y evidencia) y, una vez retenido por el
 * inventario, con su identidad, nombre, tipo, fabricante, presencia y marcas de tiempo. MAC e IPv6 son null si no se
 * observaron; un equipo recién observado tiene identidad vacía, presencia OBSERVED y tiempos en cero.
 *
 * @param id identidad estable en su red: "mac:...|ip:..." con MAC unicast o "ip:..." sin ella; vacía al observarlo
 * @param ip dirección con la que se descubrió (IPv4 salvo en redes solo IPv6)
 * @param mac dirección física observada en el enlace o anunciada por el propio equipo
 * @param router verdadero si el equipo enruta el tramo (puerta de enlace o salto de la traza)
 * @param v6 IPv6 global o, si no tiene, ULA
 * @param v6Local IPv6 de enlace local
 * @param reported direcciones que el propio equipo anunció (SNMP IP-MIB); no prueban alcance
 * @param name nombre visible: anunciado, PTR, modelo o el de su router
 * @param kind tipo deducido; null mientras no se clasifique
 * @param hostname nombre anunciado en la LAN (NBNS, mDNS, SNMP)
 * @param vendor fabricante por OUI o anunciado
 * @param evidence evidencia de IPv6, Android y servicios
 * @param presence si respondió en la última ronda medida
 * @param seenAt última respuesta (epoch ms)
 * @param metadataAt última identificación de nombre o servicios (epoch ms)
 */
public record Device(String id, Ip ip, Mac mac, boolean router, Ip v6, Ip v6Local, List<Ip> reported, String name,
                     DeviceKind kind, String hostname, String vendor, HostEvidence evidence, Presence presence,
                     long seenAt, long metadataAt) {
    /** Presencia del equipo en las rondas medidas de su red. */
    public enum Presence {OBSERVED, PENDING, UNRESPONSIVE}

    /** Exige la IP y normaliza los campos opcionales nulos. */
    public Device {
        Objects.requireNonNull(ip);
        id = id == null ? "" : id;
        reported = reported == null ? List.of() : List.copyOf(reported);
        name = name == null ? "" : name;
        hostname = hostname == null ? "" : hostname;
        vendor = vendor == null ? "" : vendor;
        evidence = evidence == null ? HostEvidence.NONE : evidence;
        presence = presence == null ? Presence.OBSERVED : presence;
    }

    /** Equipo observado por un sondeo, todavía sin identidad ni metadatos del inventario. */
    public Device(Ip ip, Mac mac, boolean router, Ip v6, Ip v6Local, HostEvidence evidence) {
        this("", ip, mac, router, v6, v6Local, List.of(), "", null, "", "", evidence, Presence.OBSERVED, 0, 0);
    }

    /** Equipo observado por un sondeo sin evidencia adicional. */
    public Device(Ip ip, Mac mac, boolean router, Ip v6, Ip v6Local) {
        this(ip, mac, router, v6, v6Local, HostEvidence.NONE);
    }

    /** Todas sus direcciones sin repetir: la de descubrimiento, sus IPv6 y las que anunció. */
    public List<Ip> addresses() {
        List<Ip> out = new ArrayList<>(List.of(ip));
        if (v6 != null && !out.contains(v6)) out.add(v6);
        if (v6Local != null && !out.contains(v6Local)) out.add(v6Local);
        for (Ip address: reported) if (out.stream().noneMatch(known -> known.same(address))) out.add(address);
        return out;
    }

    /**
     * IPv6 asignables del equipo de un alcance: las globales (públicas) o cualquier otra (enlace, ULA), la misma
     * división que muestran la tabla de dispositivos y el reporte.
     */
    public List<Ip> v6(boolean global) {
        return addresses().stream().filter(address -> address.v6() && address.assignable() && address.global() == global).toList();
    }
}
