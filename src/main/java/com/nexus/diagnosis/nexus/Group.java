package com.nexus.diagnosis.nexus;

import com.nexus.diagnosis.nexus.Slot.Occupancy;
import javafx.beans.property.SimpleStringProperty;
import javafx.beans.property.StringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;

// GRUPO EDITABLE QUE ADMINISTRA UN RANGO FIJO DE SLOTS IPV4.
public final class Group {
    private static final Object ASSIGN_LOCK = new Object();

    private final StringProperty name;
    private final String base;
    private final int lo;
    private final int hi;
    private final ObservableList<Slot> slots;

    // CREA UN GRUPO SOBRE UNA BASE A.B.C Y UN RANGO INCLUSIVO DE HOSTS.
    public Group(String name, String base, int lo, int hi) {
        this.base = validBase(base);
        if (lo < 1 || hi > 254 || lo > hi) throw new IllegalArgumentException("rango de hosts inválido");
        this.name = new SimpleStringProperty(this, "name", name == null ? "" : name);
        this.lo = lo;
        this.hi = hi;
        ObservableList<Slot> created = FXCollections.observableArrayList();
        for (int octet = lo; octet <= hi; octet++) created.add(new Slot(this, octet));
        slots = FXCollections.unmodifiableObservableList(created);
    }

    // DEVUELVE EL NOMBRE EDITABLE DEL GRUPO.
    public String name() {
        return name.get();
    }

    // CAMBIA EL NOMBRE VISIBLE DEL GRUPO.
    public void name(String value) {
        name.set(value == null ? "" : value);
    }

    // EXPONE LA PROPIEDAD EDITABLE DEL NOMBRE.
    public StringProperty nameProperty() {
        return name;
    }

    // DEVUELVE LA BASE IPV4 A.B.C VALIDADA.
    public String base() {
        return base;
    }

    // DEVUELVE EL PRIMER OCTETO DE HOST DEL RANGO.
    public int lo() {
        return lo;
    }

    // DEVUELVE EL ULTIMO OCTETO DE HOST DEL RANGO.
    public int hi() {
        return hi;
    }

    // DEVUELVE LA LISTA OBSERVABLE Y ESTRUCTURALMENTE INMUTABLE DE SLOTS.
    public ObservableList<Slot> slots() {
        return slots;
    }

    // ASIGNA O MUEVE UN DISPOSITIVO Y PERMUTA OCUPANTES CUANDO CORRESPONDE.
    public boolean assign(Device device, Slot target) {
        if (device == null) throw new NullPointerException("device");
        if (target == null) throw new NullPointerException("target");
        if (target.group() != this) throw new IllegalArgumentException("el slot pertenece a otro grupo");

        synchronized (ASSIGN_LOCK) {
            Slot source = device.slot();
            if (source == target) {
                if (target.occupant() != device) throw new IllegalStateException("device and slot disagree");
                return true;
            }
            if (source != null && source.occupant() != device)
                throw new IllegalStateException("device and source slot disagree");

            Device displaced = target.occupant();
            if (displaced != null && displaced.slot() != target)
                throw new IllegalStateException("occupant and target slot disagree");
            boolean targetOwn = !target.observedMac().isBlank() && target.observedMac().equalsIgnoreCase(device.mac());
            boolean targetBlocked = target.occupancy() != Occupancy.FREE_NO_EVIDENCE;
            if (targetBlocked && displaced != device && !targetOwn) return false;
            if (source != null && displaced != null && source.occupancy() == Occupancy.OCCUPIED
                    && source.occupant() != displaced) return false;

            if (source != null) source.occupant(null);
            device.slot(null);
            if (displaced != null) {
                target.occupant(null);
                displaced.slot(null);
                if (source != null) {
                    source.occupant(displaced);
                    displaced.slot(source);
                }
            }
            target.occupant(device);
            device.slot(target);
            return true;
        }
    }

    // LIBERA EL DISPOSITIVO SI PERTENECE A ESTE GRUPO.
    public boolean release(Device device) {
        if (device == null) throw new NullPointerException("device");
        synchronized (ASSIGN_LOCK) {
            Slot slot = device.slot();
            if (slot == null || slot.group() != this) return false;
            if (slot.occupant() != device) throw new IllegalStateException("device and slot disagree");
            slot.occupant(null);
            device.slot(null);
            return true;
        }
    }

    // BUSCA EL SLOT DE UN DISPOSITIVO DENTRO DE ESTE GRUPO.
    public Slot slotFor(Device device) {
        if (device == null) throw new NullPointerException("device");
        Slot slot = device.slot();
        return slot != null && slot.group() == this ? slot : null;
    }

    // BUSCA UN SLOT POR SU DIRECCION IPV4 EXACTA.
    public Slot findByIpv4(String ipv4) {
        if (ipv4 == null) return null;
        for (Slot slot: slots) if (ipv4.equals(slot.ipv4())) return slot;
        return null;
    }

    private static String validBase(String base) {
        if (base == null) throw new IllegalArgumentException("la base IPv4 es obligatoria");
        String[] parts = base.split("\\.", -1);
        if (parts.length != 3) throw new IllegalArgumentException("la base IPv4 debe usar A.B.C");
        for (String part: parts) {
            if (!part.matches("0|[1-9]\\d{0,2}")) throw new IllegalArgumentException("octeto de base inválido");
            int value = Integer.parseInt(part);
            if (value > 255) throw new IllegalArgumentException("octeto de base inválido");
        }
        return base;
    }
}
