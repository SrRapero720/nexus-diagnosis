package com.nexus.diagnosis.nexus;

import javafx.beans.property.*;

// SLOT ENLAZABLE DE UNA DIRECCION IPV4 DENTRO DE UN GRUPO NEXUS.
public final class Slot {
    // ESTADO OBSERVADO DE LA DIRECCIÓN DURANTE EL BARRIDO LAN DEL ORQUESTADOR.
    public enum Occupancy {UNKNOWN, FREE_NO_EVIDENCE, OWN, OCCUPIED}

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

    // DEVUELVE EL GRUPO PROPIETARIO.
    public Group group() {
        return group;
    }

    // DEVUELVE EL ULTIMO OCTETO DE LA DIRECCION.
    public int octet() {
        return octet;
    }

    // DEVUELVE LA DIRECCION IPV4 DERIVADA DEL GRUPO.
    public String ipv4() {
        return ipv4.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DE IPV4.
    public StringProperty ipv4Property() {
        return ipv4;
    }

    // DEVUELVE EL DISPOSITIVO ASIGNADO, O NULL.
    public Device occupant() {
        return occupant.get();
    }

    // EXPONE EL OCUPANTE COMO PROPIEDAD DE SOLO LECTURA.
    public ReadOnlyObjectProperty<Device> occupantProperty() {
        return occupant.getReadOnlyProperty();
    }

    // DEVUELVE SI EL BARRIDO NO CONCLUYÓ, NO OBTUVO RESPUESTA, OBSERVÓ AL CLIENTE PROPIO U OTRO OCUPANTE.
    public Occupancy occupancy() {
        return occupancy.get();
    }

    // ACTUALIZA EL RESULTADO OBSERVADO PARA EL SLOT.
    public void occupancy(Occupancy value) {
        occupancy.set(value == null ? Occupancy.UNKNOWN : value);
    }

    // EXPONE EL ESTADO DE OCUPACIÓN COMO PROPIEDAD ENLAZABLE.
    public ObjectProperty<Occupancy> occupancyProperty() {
        return occupancy;
    }

    // DEVUELVE LA MAC OBSERVADA PARA LA IPV4 DEL SLOT, VACÍA SI LA RESOLUCIÓN NO PRODUJO VECINO.
    public String observedMac() {
        return observedMac.get();
    }

    // ACTUALIZA LA IDENTIDAD ARP USADA PARA DISTINGUIR AL CLIENTE PROPIO DE UN OCUPANTE EXTERNO.
    public void observedMac(String value) {
        observedMac.set(value == null ? "" : value);
    }

    // DERIVA LA DIRECCION LINK-LOCAL DEL OCTETO DEL SLOT.
    public String linkLocal() {
        return "fe80::" + Integer.toHexString(octet);
    }

    // DERIVA LA GUA CONSERVANDO EL PREFIJO DELEGADO ANTES DE LA DIAGONAL.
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
