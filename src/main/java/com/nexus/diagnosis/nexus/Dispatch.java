package com.nexus.diagnosis.nexus;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.nexus.diagnosis.net.IpTools;
import com.nexus.diagnosis.nexus.NexusProtocol.Type;
import com.nexus.diagnosis.nexus.NexusTransport.Delivery;
import com.nexus.diagnosis.nexus.NexusTransport.Orchestrator;

/** Coordina el lote ASSIGN/APPLY y no permite aplicar hasta cerrar el barrier de asignaciones. */
public final class Dispatch {
    /** Estado agregado del lote actual. */
    public enum State { IDLE, ASSIGNING, READY, APPLYING, APPLIED, REVERTING, FAILED }

    /** Foto inmutable del progreso para la interfaz. */
    public record Status(State state, int completed, int total, String detail) {
        /** Indica si el barrier permite enviar APPLY. */
        public boolean canApply() {
            return state == State.READY;
        }
    }

    /** Observador ligero del progreso del lote. */
    public interface Listener {
        void changed(Status status);
    }

    interface Sender {
        boolean assign(Assignment assignment);
        boolean apply(long sid, UUID applyId);
        boolean revert(long sid, UUID applyId);
    }

    private record Entry(Assignment assignment, boolean assigned, boolean applied) {
        Entry markAssigned() { return new Entry(assignment, true, applied); }
        Entry markApplied() { return new Entry(assignment, assigned, true); }
        Entry markReverted() { return new Entry(assignment, assigned, false); }
    }

    private final Sender sender;
    private final Listener listener;
    private final Map<Long, Entry> batch = new LinkedHashMap<>();
    private final Set<Long> applyDone = new LinkedHashSet<>(), reverting = new LinkedHashSet<>();
    private Status status = new Status(State.IDLE, 0, 0, "Sin asignaciones pendientes");
    private boolean rollbackMode;
    private String rollbackReason = "";

    /** Crea un coordinador sobre el socket del orquestador. */
    public Dispatch(Orchestrator orchestrator, Listener listener) {
        if (orchestrator == null) throw new NullPointerException("orchestrator");
        this.sender = new Sender() {
            @Override public boolean assign(Assignment assignment) { return orchestrator.assign(assignment); }
            @Override public boolean apply(long sid, UUID applyId) { return orchestrator.apply(sid, applyId); }
            @Override public boolean revert(long sid, UUID applyId) { return orchestrator.revert(sid, applyId); }
        };
        this.listener = listener == null ? status -> {} : listener;
    }

    Dispatch(Sender sender, Listener listener) {
        this.sender = sender;
        this.listener = listener == null ? status -> {} : listener;
    }

    /**
     * Construye y envia ASSIGN para cada dispositivo colocado en un slot. El prefijo IPv4 es /24 y las
     * direcciones IPv6 se derivan del slot; una GUA solo se emite cuando existe prefijo delegado.
     */
    public boolean assign(Collection<Device> devices, List<String> dnsV4, List<String> dnsV6, String gatewayV4,
                          String delegatedPrefix) {
        List<String> v4 = dns(dnsV4, false), v6 = dns(dnsV6, true);
        InetAddress gateway = IpTools.parseIp(gatewayV4);
        if (!(gateway instanceof Inet4Address)) throw new IllegalArgumentException("puerta de enlace IPv4 invalida");

        List<Assignment> assignments = new ArrayList<>();
        Set<String> assignedIps = new LinkedHashSet<>();
        if (devices != null) {
            for (Device device: devices) {
                if (device == null || device.slot() == null) continue;
                Slot slot = device.slot();
                boolean own = !slot.observedMac().isBlank() && slot.observedMac().equalsIgnoreCase(device.mac());
                if (slot.occupancy() == Slot.Occupancy.UNKNOWN)
                    throw new IllegalArgumentException("IPv4 sin verificar: " + slot.ipv4());
                if ((slot.occupancy() == Slot.Occupancy.OCCUPIED || slot.occupancy() == Slot.Occupancy.OWN) && !own)
                    throw new IllegalArgumentException("IPv4 ocupada externamente: " + slot.ipv4());
                if (!assignedIps.add(slot.ipv4()))
                    throw new IllegalArgumentException("IPv4 repetida en el lote: " + slot.ipv4());
                String gua = delegatedPrefix == null || delegatedPrefix.isBlank() ? "" : slot.gua(delegatedPrefix);
                String name = device.assignedName().isBlank() ? device.host() : device.assignedName();
                assignments.add(new Assignment(UUID.randomUUID(), device.sid(), name, slot.ipv4(), 24,
                        gateway.getHostAddress(), slot.linkLocal(), gua, v4, v6));
            }
        }

        Status first;
        synchronized (this) {
            if (status.state() == State.ASSIGNING || status.state() == State.APPLYING || status.state() == State.REVERTING)
                return false;
            batch.clear();
            applyDone.clear();
            reverting.clear();
            rollbackMode = false;
            rollbackReason = "";
            for (Assignment assignment: assignments) batch.put(assignment.deviceSid(), new Entry(assignment, false, false));
            if (batch.isEmpty()) {
                status = new Status(State.FAILED, 0, 0, "No hay dispositivos colocados en slots");
            } else {
                status = new Status(State.ASSIGNING, 0, batch.size(), "Enviando asignaciones");
            }
            first = status;
        }
        listener.changed(first);
        if (assignments.isEmpty()) return false;

        for (Assignment assignment: assignments) {
            if (!sender.assign(assignment)) {
                fail("No se pudo enviar ASSIGN a " + assignment.hostName());
                return false;
            }
        }
        return true;
    }

    /** Consume un ACK fiable del transporte y avanza el barrier si pertenece al lote vigente. */
    public void delivered(Delivery delivery) {
        if (delivery == null || delivery.applyId() == null) return;
        Status changed = null;
        List<Assignment> rollback = new ArrayList<>();
        synchronized (this) {
            Entry entry = batch.get(delivery.sid());
            if (entry == null || !entry.assignment().id().equals(delivery.applyId())) return;
            if (status.state() == State.ASSIGNING && delivery.request() == Type.ASSIGN) {
                if (!delivery.ok()) {
                    status = new Status(State.FAILED, assignedCount(), batch.size(),
                            "ASSIGN rechazado por " + label(entry) + detail(delivery));
                } else if (!entry.assigned()) {
                    batch.put(delivery.sid(), entry.markAssigned());
                    int done = assignedCount();
                    status = done == batch.size()
                            ? new Status(State.READY, done, batch.size(), "Todas las asignaciones fueron recibidas")
                            : new Status(State.ASSIGNING, done, batch.size(), "Asignaciones recibidas " + done + '/' + batch.size());
                }
                changed = status;
            } else if (delivery.request() == Type.APPLY && (status.state() == State.APPLYING || rollbackMode)) {
                if (applyDone.add(delivery.sid())) {
                    if (delivery.ok()) batch.put(delivery.sid(), entry.markApplied());
                    else {
                        rollbackMode = true;
                        rollbackReason = "APPLY rechazado por " + label(entry) + detail(delivery);
                    }
                }
                if (rollbackMode) {
                    for (Map.Entry<Long, Entry> candidate: batch.entrySet()) {
                        if (candidate.getValue().applied() && reverting.add(candidate.getKey()))
                            rollback.add(candidate.getValue().assignment());
                    }
                    status = rollbackFinished()
                            ? new Status(State.FAILED, applyDone.size(), batch.size(), rollbackReason + " · cambios revertidos")
                            : new Status(State.REVERTING, batch.size() - appliedCount(), batch.size(),
                            rollbackReason + " · revirtiendo clientes ya aplicados");
                } else {
                    int done = applyDone.size();
                    status = done == batch.size()
                            ? new Status(State.APPLIED, done, batch.size(), "Configuración aplicada en todos los clientes")
                            : new Status(State.APPLYING, done, batch.size(), "Ordenes recibidas " + done + '/' + batch.size());
                }
                changed = status;
            } else if (delivery.request() == Type.REVERT && (status.state() == State.REVERTING
                    || status.state() == State.APPLIED || status.state() == State.FAILED)) {
                reverting.remove(delivery.sid());
                if (delivery.ok() && entry.applied()) batch.put(delivery.sid(), entry.markReverted());
                if (!delivery.ok()) {
                    status = new Status(State.FAILED, appliedCount(), batch.size(),
                            "REVERT rechazado por " + label(entry) + detail(delivery));
                } else if (rollbackMode) {
                    status = rollbackFinished()
                            ? new Status(State.FAILED, applyDone.size(), batch.size(), rollbackReason + " · cambios revertidos")
                            : new Status(State.REVERTING, batch.size() - appliedCount(), batch.size(),
                            rollbackReason + " · esperando rollback");
                } else {
                    int remaining = appliedCount();
                    status = remaining == 0
                            ? new Status(State.READY, batch.size(), batch.size(), "Todos los clientes volvieron a su configuración anterior")
                            : new Status(State.APPLIED, batch.size() - remaining, batch.size(),
                            "Configuración revertida en " + label(entry));
                }
                changed = status;
            }
        }
        if (changed != null) listener.changed(changed);
        for (Assignment assignment: rollback) sendRevert(assignment);
    }

    /** Envia APPLY para los UUID staged solo cuando todos los ASSIGN_ACK fueron correctos. */
    public boolean apply() {
        List<Assignment> assignments;
        Status applying;
        synchronized (this) {
            if (status.state() != State.READY) return false;
            assignments = batch.values().stream().map(Entry::assignment).toList();
            applyDone.clear();
            reverting.clear();
            rollbackMode = false;
            rollbackReason = "";
            status = new Status(State.APPLYING, 0, batch.size(), "Enviando orden de aplicacion");
            applying = status;
        }
        listener.changed(applying);
        for (int i = 0; i < assignments.size(); i++) {
            Assignment assignment = assignments.get(i);
            if (!sender.apply(assignment.deviceSid(), assignment.id())) {
                List<Assignment> rollback = new ArrayList<>();
                Status changed;
                synchronized (this) {
                    rollbackMode = true;
                    rollbackReason = "No se pudo enviar APPLY a " + assignment.hostName();
                    for (int j = i; j < assignments.size(); j++) applyDone.add(assignments.get(j).deviceSid());
                    for (Map.Entry<Long, Entry> candidate: batch.entrySet()) {
                        if (candidate.getValue().applied() && reverting.add(candidate.getKey()))
                            rollback.add(candidate.getValue().assignment());
                    }
                    status = rollbackFinished()
                            ? new Status(State.FAILED, applyDone.size(), batch.size(), rollbackReason + " · sin cambios pendientes")
                            : new Status(State.REVERTING, batch.size() - appliedCount(), batch.size(),
                            rollbackReason + " · esperando y revirtiendo clientes enviados");
                    changed = status;
                }
                listener.changed(changed);
                for (Assignment applied: rollback) sendRevert(applied);
                return false;
            }
        }
        return true;
    }

    /** Revierte un cliente aplicado usando la instantanea firmada que guardo antes de escribir. */
    public boolean revert(long sid) {
        Assignment assignment;
        Status revertingStatus;
        synchronized (this) {
            if (status.state() != State.APPLIED && status.state() != State.FAILED) return false;
            Entry entry = batch.get(sid);
            if (entry == null || !entry.applied() || !reverting.add(sid)) return false;
            assignment = entry.assignment();
            status = new Status(State.REVERTING, 0, 1, "Revirtiendo " + label(entry));
            revertingStatus = status;
        }
        listener.changed(revertingStatus);
        if (sender.revert(sid, assignment.id())) return true;
        synchronized (this) { reverting.remove(sid); }
        fail("No se pudo enviar REVERT a " + assignment.hostName());
        return false;
    }

    /** Indica si el cliente tiene una asignacion aplicada que puede revertirse. */
    public synchronized boolean canRevert(long sid) {
        Entry entry = batch.get(sid);
        return (status.state() == State.APPLIED || status.state() == State.FAILED)
                && entry != null && entry.applied() && !reverting.contains(sid);
    }

    /** Devuelve una copia del lote por sid. */
    public synchronized Map<Long, Assignment> assignments() {
        Map<Long, Assignment> copy = new LinkedHashMap<>();
        for (Map.Entry<Long, Entry> entry: batch.entrySet()) copy.put(entry.getKey(), entry.getValue().assignment());
        return Map.copyOf(copy);
    }

    /** Devuelve el estado actual del barrier. */
    public synchronized Status status() {
        return status;
    }

    private void fail(String detail) {
        Status failed;
        synchronized (this) {
            if (status.state() == State.FAILED) return;
            int done = status.state() == State.APPLYING ? appliedCount() : assignedCount();
            status = new Status(State.FAILED, done, batch.size(), detail);
            failed = status;
        }
        listener.changed(failed);
    }

    private int assignedCount() {
        int count = 0;
        for (Entry entry: batch.values()) if (entry.assigned()) count++;
        return count;
    }

    private int appliedCount() {
        int count = 0;
        for (Entry entry: batch.values()) if (entry.applied()) count++;
        return count;
    }

    private boolean rollbackFinished() {
        return rollbackMode && applyDone.size() == batch.size() && appliedCount() == 0 && reverting.isEmpty();
    }

    private void sendRevert(Assignment assignment) {
        if (sender.revert(assignment.deviceSid(), assignment.id())) return;
        synchronized (this) { reverting.remove(assignment.deviceSid()); }
        fail("No se pudo enviar REVERT a " + assignment.hostName());
    }

    private static List<String> dns(List<String> values, boolean ipv6) {
        Set<String> clean = new LinkedHashSet<>();
        if (values != null) for (String value: values) if (value != null && !value.isBlank()) clean.add(value.trim());
        if (clean.size() > 2) throw new IllegalArgumentException("maximo dos DNS por familia");
        for (String value: clean) {
            InetAddress address = IpTools.parseIp(value);
            if (ipv6 && !(address instanceof Inet6Address) || !ipv6 && !(address instanceof Inet4Address))
                throw new IllegalArgumentException("DNS " + (ipv6 ? "IPv6" : "IPv4") + " invalido: " + value);
        }
        return List.copyOf(clean);
    }

    private static String label(Entry entry) {
        String host = entry.assignment().hostName();
        return host.isBlank() ? Long.toString(entry.assignment().deviceSid()) : host;
    }

    private static String detail(Delivery delivery) {
        return delivery.detail() == null || delivery.detail().isBlank() ? "" : " · " + delivery.detail();
    }
}
