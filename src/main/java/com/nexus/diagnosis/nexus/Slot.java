package com.nexus.diagnosis.nexus;

import javafx.beans.property.ObjectProperty;
import javafx.beans.property.ReadOnlyObjectProperty;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.beans.property.SimpleObjectProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.beans.property.StringProperty;

/** Slot enlazable de una direccion IPv4 dentro de un grupo Nexus. */
public final class Slot {
    /** Estado observado de la dirección durante el barrido LAN del orquestador. */
    public enum Occupancy { UNKNOWN, FREE_NO_EVIDENCE, OWN, OCCUPIED }

    private final Group group;
    private final int octet;
    private final StringProperty ipv4;
    private final ReadOnlyObjectWrapper<Device> occupant = new ReadOnlyObjectWrapper<>(this, "occupant");
    private final ObjectProperty<Occupancy> occupancy = new SimpleObjectProperty<>(this, "occupancy", Occupancy.UNKNOWN);
    private final StringProperty observedMac = new SimpleStringProperty(this, "observedMac", "");

    Slot(Group group, int octet) {
        this.group = group;
        this.octet = octet;
        this.ipv4 = new SimpleStringProperty(this, "ipv4", group.base() + "." + octet);
    }

    /** Devuelve el grupo propietario. */
    public Group group() {
        return group;
    }

    /** Devuelve el ultimo octeto de la direccion. */
    public int octet() {
        return octet;
    }

    /** Devuelve la direccion IPv4 derivada del grupo. */
    public String ipv4() {
        return ipv4.get();
    }

    /** Expone la propiedad enlazable de IPv4. */
    public StringProperty ipv4Property() {
        return ipv4;
    }

    /** Devuelve el dispositivo asignado, o null. */
    public Device occupant() {
        return occupant.get();
    }

    /** Expone el ocupante como propiedad de solo lectura. */
    public ReadOnlyObjectProperty<Device> occupantProperty() {
        return occupant.getReadOnlyProperty();
    }

    /** Devuelve si el barrido no concluyó, no obtuvo respuesta, observó al cliente propio u otro ocupante. */
    public Occupancy occupancy() {
        return occupancy.get();
    }

    /** Actualiza el resultado observado para el slot. */
    public void occupancy(Occupancy value) {
        occupancy.set(value == null ? Occupancy.UNKNOWN : value);
    }

    /** Expone el estado de ocupación como propiedad enlazable. */
    public ObjectProperty<Occupancy> occupancyProperty() {
        return occupancy;
    }

    /** Devuelve la MAC observada para la IPv4 del slot, vacía si la resolución no produjo vecino. */
    public String observedMac() {
        return observedMac.get();
    }

    /** Actualiza la identidad ARP usada para distinguir al cliente propio de un ocupante externo. */
    public void observedMac(String value) {
        observedMac.set(value == null ? "" : value);
    }

    /** Deriva la direccion link-local del octeto del slot. */
    public String linkLocal() {
        return "fe80::" + Integer.toHexString(octet);
    }

    /** Deriva la GUA conservando el prefijo delegado antes de la diagonal. */
    public String gua(String prefix) {
        if (prefix == null || prefix.isBlank()) throw new IllegalArgumentException("el prefijo no puede estar vacío");
        String base = prefix.trim();
        int slash = base.indexOf('/');
        if (slash >= 0) base = base.substring(0, slash);
        if (base.isEmpty()) throw new IllegalArgumentException("el prefijo no puede estar vacío");
        if (!base.endsWith("::")) base += base.endsWith(":") ? ":" : "::";
        return base + Integer.toHexString(octet);
    }

    void occupant(Device value) {
        occupant.set(value);
    }
}
