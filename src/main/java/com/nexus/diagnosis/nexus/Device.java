package com.nexus.diagnosis.nexus;

import javafx.beans.property.*;

// MODELO ENLAZABLE DE UN DISPOSITIVO NEXUS CON IDENTIDAD ESTABLE.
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

    // CREA UN DISPOSITIVO CON UN IDENTIFICADOR POSITIVO E INMUTABLE.
    public Device(long sid) {
        if (sid <= 0) throw new IllegalArgumentException("sid must be positive");
        this.sid = sid;
    }

    // DEVUELVE LA IDENTIDAD ESTABLE DEL DISPOSITIVO.
    public long sid() {
        return sid;
    }

    // ACTUALIZA EL ESTADO OBSERVADO SIN REEMPLAZAR LA INSTANCIA ENLAZADA.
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

    // DEVUELVE EL HOST OBSERVADO.
    public String host() {
        return host.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DEL HOST.
    public StringProperty hostProperty() {
        return host;
    }

    // DEVUELVE EL NOMBRE ASIGNADO POR EL TECNICO.
    public String assignedName() {
        return assignedName.get();
    }

    // CAMBIA EL NOMBRE ASIGNADO POR EL TECNICO.
    public void assignedName(String value) {
        assignedName.set(text(value));
    }

    // EXPONE LA PROPIEDAD EDITABLE DEL NOMBRE ASIGNADO.
    public StringProperty assignedNameProperty() {
        return assignedName;
    }

    // DEVUELVE LA IPV4 OBSERVADA.
    public String ipv4() {
        return ipv4.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DE IPV4.
    public StringProperty ipv4Property() {
        return ipv4;
    }

    // DEVUELVE LA DIRECCION MAC OBSERVADA.
    public String mac() {
        return mac.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DE MAC.
    public StringProperty macProperty() {
        return mac;
    }

    // INDICA SI EL DISPOSITIVO SIGUE VISIBLE.
    public boolean online() {
        return online.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DE PRESENCIA.
    public BooleanProperty onlineProperty() {
        return online;
    }

    // INDICA SI EL DISPOSITIVO PARTICIPA EN MODO NEXUS.
    public boolean nexus() {
        return nexus.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DE PARTICIPACION NEXUS.
    public BooleanProperty nexusProperty() {
        return nexus;
    }

    // INDICA SI EL CLIENTE DISPONE DEL AYUDANTE PRIVILEGIADO.
    public boolean hasHelper() {
        return hasHelper.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DEL AYUDANTE.
    public BooleanProperty hasHelperProperty() {
        return hasHelper;
    }

    // INDICA SI ESTE DISPOSITIVO DEBE RECIBIR UNA GUA TEMPORAL.
    public boolean temporaryIpv6() {
        return temporaryIpv6.get();
    }

    // CAMBIA LA PREFERENCIA DE GUA TEMPORAL DE ESTE DISPOSITIVO.
    public void temporaryIpv6(boolean value) {
        temporaryIpv6.set(value);
    }

    // EXPONE LA PREFERENCIA ENLAZABLE DE GUA TEMPORAL.
    public BooleanProperty temporaryIpv6Property() {
        return temporaryIpv6;
    }

    // DEVUELVE EL HOST DEL ORQUESTADOR CONECTADO.
    public String orchestratorHost() {
        return orchestratorHost.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DEL ORQUESTADOR.
    public StringProperty orchestratorHostProperty() {
        return orchestratorHost;
    }

    // DEVUELVE EL RESUMEN PREPARADO PENDIENTE DE APLICAR.
    public String stagedSummary() {
        return stagedSummary.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DEL RESUMEN PREPARADO.
    public StringProperty stagedSummaryProperty() {
        return stagedSummary;
    }

    // DEVUELVE EL RESUMEN DE LA CONFIGURACION APLICADA.
    public String appliedSummary() {
        return appliedSummary.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DEL RESUMEN APLICADO.
    public StringProperty appliedSummaryProperty() {
        return appliedSummary;
    }

    // DEVUELVE EL INSTANTE DE LA ULTIMA OBSERVACION.
    public long lastSeen() {
        return lastSeen.get();
    }

    // EXPONE LA PROPIEDAD ENLAZABLE DE LA ULTIMA OBSERVACION.
    public LongProperty lastSeenProperty() {
        return lastSeen;
    }

    // DEVUELVE EL SLOT ACTUALMENTE OCUPADO, O NULL.
    public Slot slot() {
        return slot.get();
    }

    // EXPONE EL SLOT COMO PROPIEDAD DE SOLO LECTURA.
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
