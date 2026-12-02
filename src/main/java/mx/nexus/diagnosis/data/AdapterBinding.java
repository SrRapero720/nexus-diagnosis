package mx.nexus.diagnosis.data;

/** Componente enlazado a un adaptador (protocolo, cliente o servicio) con su identificador, nombre visible y estado. */
public record AdapterBinding(String componentId, String displayName, boolean enabled) {}
