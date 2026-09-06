package com.nexus.diagnosis.nexus;

import javafx.beans.property.*;

/**
 * Modelo enlazable de un dispositivo Nexus con identidad estable.
 */
public final class Device {
    private final long sid;
    private final StringProperty host = new SimpleStringProperty(this, "host", "");
    private final StringProperty assignedName = new SimpleStringProperty(this, "assignedName", "");
    private final StringProperty ipv4 = new SimpleStringProperty(this, "ipv4", "");
    private final StringProperty mac = new SimpleStringProperty(this, "mac", "");
    private final BooleanProperty online = new SimpleBooleanProperty(this, "online");
    private final BooleanProperty nexus = new SimpleBooleanProperty(this, "nexus");
    private final BooleanProperty hasHelper = new SimpleBooleanProperty(this, "hasHelper");
    private final BooleanProperty temporaryIpv6 = new SimpleBooleanProperty(this, "temporaryIpv6");
    private final StringProperty orchestratorHost = new SimpleStringProperty(this, "orchestratorHost", "");
    private final StringProperty stagedSummary = new SimpleStringProperty(this, "stagedSummary", "");
    private final StringProperty appliedSummary = new SimpleStringProperty(this, "appliedSummary", "");
    private final LongProperty lastSeen = new SimpleLongProperty(this, "lastSeen");
    private final ReadOnlyObjectWrapper<Slot> slot = new ReadOnlyObjectWrapper<>(this, "slot");

    /**
     * Crea un dispositivo con un identificador positivo e inmutable.
     */
    public Device(long sid) {
        if (sid <= 0) throw new IllegalArgumentException("sid must be positive");
        this.sid = sid;
    }

    /**
     * Devuelve la identidad estable del dispositivo.
     */
    public long sid() {
        return sid;
    }

    /**
     * Actualiza el estado observado sin reemplazar la instancia enlazada.
     */
    public void update(String host, String assignedName, String ipv4, String mac, boolean online, boolean nexus,
                       boolean hasHelper, String orchestratorHost, String stagedSummary, String appliedSummary,
                       long lastSeen) {
        this.host.set(text(host));
        if (this.assignedName.get().isEmpty()) this.assignedName.set(text(assignedName));
        this.ipv4.set(text(ipv4));
        this.mac.set(text(mac));
        this.online.set(online);
        this.nexus.set(nexus);
        this.hasHelper.set(hasHelper);
        this.orchestratorHost.set(text(orchestratorHost));
        this.stagedSummary.set(text(stagedSummary));
        this.appliedSummary.set(text(appliedSummary));
        this.lastSeen.set(lastSeen);
    }

    /**
     * Devuelve el host observado.
     */
    public String host() {
        return host.get();
    }

    /**
     * Expone la propiedad enlazable del host.
     */
    public StringProperty hostProperty() {
        return host;
    }

    /**
     * Devuelve el nombre asignado por el tecnico.
     */
    public String assignedName() {
        return assignedName.get();
    }

    /**
     * Cambia el nombre asignado por el tecnico.
     */
    public void assignedName(String value) {
        assignedName.set(text(value));
    }

    /**
     * Expone la propiedad editable del nombre asignado.
     */
    public StringProperty assignedNameProperty() {
        return assignedName;
    }

    /**
     * Devuelve la IPv4 observada.
     */
    public String ipv4() {
        return ipv4.get();
    }

    /**
     * Expone la propiedad enlazable de IPv4.
     */
    public StringProperty ipv4Property() {
        return ipv4;
    }

    /**
     * Devuelve la direccion MAC observada.
     */
    public String mac() {
        return mac.get();
    }

    /**
     * Expone la propiedad enlazable de MAC.
     */
    public StringProperty macProperty() {
        return mac;
    }

    /**
     * Indica si el dispositivo sigue visible.
     */
    public boolean online() {
        return online.get();
    }

    /**
     * Expone la propiedad enlazable de presencia.
     */
    public BooleanProperty onlineProperty() {
        return online;
    }

    /**
     * Indica si el dispositivo participa en Modo Nexus.
     */
    public boolean nexus() {
        return nexus.get();
    }

    /**
     * Expone la propiedad enlazable de participacion Nexus.
     */
    public BooleanProperty nexusProperty() {
        return nexus;
    }

    /**
     * Indica si el cliente dispone del ayudante privilegiado.
     */
    public boolean hasHelper() {
        return hasHelper.get();
    }

    /**
     * Expone la propiedad enlazable del ayudante.
     */
    public BooleanProperty hasHelperProperty() {
        return hasHelper;
    }

    /**
     * Indica si este dispositivo debe recibir una GUA temporal.
     */
    public boolean temporaryIpv6() {
        return temporaryIpv6.get();
    }

    /**
     * Cambia la preferencia de GUA temporal de este dispositivo.
     */
    public void temporaryIpv6(boolean value) {
        temporaryIpv6.set(value);
    }

    /**
     * Expone la preferencia enlazable de GUA temporal.
     */
    public BooleanProperty temporaryIpv6Property() {
        return temporaryIpv6;
    }

    /**
     * Devuelve el host del orquestador conectado.
     */
    public String orchestratorHost() {
        return orchestratorHost.get();
    }

    /**
     * Expone la propiedad enlazable del orquestador.
     */
    public StringProperty orchestratorHostProperty() {
        return orchestratorHost;
    }

    /**
     * Devuelve el resumen preparado pendiente de aplicar.
     */
    public String stagedSummary() {
        return stagedSummary.get();
    }

    /**
     * Expone la propiedad enlazable del resumen preparado.
     */
    public StringProperty stagedSummaryProperty() {
        return stagedSummary;
    }

    /**
     * Devuelve el resumen de la configuracion aplicada.
     */
    public String appliedSummary() {
        return appliedSummary.get();
    }

    /**
     * Expone la propiedad enlazable del resumen aplicado.
     */
    public StringProperty appliedSummaryProperty() {
        return appliedSummary;
    }

    /**
     * Devuelve el instante de la ultima observacion.
     */
    public long lastSeen() {
        return lastSeen.get();
    }

    /**
     * Expone la propiedad enlazable de la ultima observacion.
     */
    public LongProperty lastSeenProperty() {
        return lastSeen;
    }

    /**
     * Devuelve el slot actualmente ocupado, o null.
     */
    public Slot slot() {
        return slot.get();
    }

    /**
     * Expone el slot como propiedad de solo lectura.
     */
    public ReadOnlyObjectProperty<Slot> slotProperty() {
        return slot.getReadOnlyProperty();
    }

    void slot(Slot value) {
        slot.set(value);
    }

    @Override
    public boolean equals(Object other) {
        return this == other || other instanceof Device device && sid == device.sid;
    }

    @Override
    public int hashCode() {
        return Long.hashCode(sid);
    }

    private static String text(String value) {
        return value == null ? "" : value;
    }
}
