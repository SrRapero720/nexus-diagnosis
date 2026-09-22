package com.nexus.diagnosis.nexus;

import com.nexus.diagnosis.net.AdapterFacts;
import com.nexus.diagnosis.net.HelperProtocol.Op;
import com.nexus.diagnosis.net.NetConfig;
import com.nexus.diagnosis.net.NetConfig.Apply;
import com.nexus.diagnosis.net.NetConfig.ApplyResult;
import com.nexus.diagnosis.net.NetConfig.BatchResult;
import com.nexus.diagnosis.net.NetConfig.Target;
import com.nexus.diagnosis.nexus.NexusTransport.ConfigResult;
import com.nexus.diagnosis.nexus.NexusTransport.Configurator;
import com.nexus.diagnosis.nexus.NexusTransport.Identity;
import com.nexus.diagnosis.win.Iphlp;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.function.Supplier;

// TRADUCE UNA ASIGNACION NEXUS A UNA TRANSACCION PRIVILEGIADA SOBRE EL ADAPTADOR LOCAL.
public final class NexusApply implements Configurator {
    private final Supplier<Identity> identity;
    private UUID appliedId;
    private Target appliedTarget;

    public NexusApply(Supplier<Identity> identity) {
        this.identity = identity;
    }

    @Override
    public synchronized ConfigResult apply(Assignment assignment, Runnable rehome, CountDownLatch rehomed) {
        AdapterFacts.Nic nic = localNic();
        if (nic == null || !NetConfig.validGuid(nic.guid()))
            return new ConfigResult(false, false, "no se encontró el adaptador de la sesión Nexus");
        Target target = new Target(nic.ifIndex(), nic.guid());
        String preflight = conflict(target, nic, assignment.ipv4(), assignment.gatewayV4());
        if (preflight != null) return new ConfigResult(false, false, preflight);
        String localName = System.getenv("COMPUTERNAME");
        boolean rename = !assignment.hostName().equalsIgnoreCase(localName);
        List<Apply> operations = operations(target, assignment, localName);

        BatchResult result = NetConfig.applyViaHelper(operations, rehome, rehomed);
        if (result.committed()) {
            appliedId = assignment.id();
            appliedTarget = target;
            return new ConfigResult(true, false, rename ? "nombre aplicado; requiere reinicio" : detail(result));
        }
        return new ConfigResult(false, result.reverted(), detail(result));
    }

    // CONSTRUYE EL LOTE COMPLETO ANTES DE ABRIR EL HELPER; DNS VACIO RESTAURA EL MODO AUTOMATICO.
    static List<Apply> operations(Target target, Assignment assignment, String localName) {
        List<Apply> operations = new ArrayList<>(5);
        operations.add(new Apply(Op.SET_IPV4, target.ifIndex(), target.ifGuid(), 4, assignment.ipv4(),
                assignment.gatewayV4(), assignment.prefixLength(), NetConfig.LIFETIME_INFINITE,
                NetConfig.LIFETIME_INFINITE, List.of(), "", false));
        operations.add(new Apply(Op.SET_IPV6, target.ifIndex(), target.ifGuid(), 6, assignment.ipv6LinkLocal(), "", 64,
                NetConfig.LIFETIME_INFINITE, NetConfig.LIFETIME_INFINITE, List.of(), "", false));
        if (!assignment.ipv6Global().isBlank()) {
            operations.add(new Apply(Op.SET_IPV6, target.ifIndex(), target.ifGuid(), 6, assignment.ipv6Global(), "",
                    assignment.ipv6PrefixLength(), NetConfig.LIFETIME_INFINITE, NetConfig.LIFETIME_INFINITE,
                    List.of(), "", assignment.temporaryIpv6()));
        }
        List<String> dns = new ArrayList<>(assignment.dnsV4());
        dns.addAll(assignment.dnsV6());
        // LISTA VACIA ES UNA OPERACION EXPLICITA: RESTAURA DNS AUTOMATICO EN AMBAS FAMILIAS.
        operations.add(new Apply(Op.SET_DNS, target.ifIndex(), target.ifGuid(), 0, "", "", 0,
                0, 0, dns, "", false));
        boolean rename = !assignment.hostName().equalsIgnoreCase(localName);
        if (rename) operations.add(new Apply(Op.SET_NAME, target.ifIndex(), target.ifGuid(), 0, "", "", 0,
                0, 0, List.of(), assignment.hostName(), false));
        return List.copyOf(operations);
    }

    @Override
    public synchronized ConfigResult revert(Assignment assignment) {
        Target target = assignment != null && assignment.id().equals(appliedId) ? appliedTarget : null;
        if (target == null) target = currentTarget();
        return restore(target);
    }

    public synchronized ConfigResult restoreLatest() {
        return restore(currentTarget());
    }

    private ConfigResult restore(Target target) {
        if (target == null) return new ConfigResult(false, false, "no se encontró el adaptador de la instantánea");
        BatchResult result = NetConfig.revertViaHelper(target);
        if (result.reverted()) {
            appliedId = null;
            appliedTarget = null;
            return new ConfigResult(true, true, detail(result));
        }
        return new ConfigResult(false, false, detail(result));
    }

    private Target currentTarget() {
        AdapterFacts.Nic nic = localNic();
        return nic == null || !NetConfig.validGuid(nic.guid()) ? null : new Target(nic.ifIndex(), nic.guid());
    }

    private AdapterFacts.Nic localNic() {
        Identity current;
        try {
            current = identity == null ? null : identity.get();
        } catch (RuntimeException e) {
            return null;
        }
        if (current == null) return null;
        AdapterFacts.Snapshot snapshot = AdapterFacts.capture();
        for (AdapterFacts.Nic nic: snapshot.nics()) {
            for (var address: nic.unicastV4()) if (address.ip().equals(current.ipv4())) return nic;
        }
        if (!current.mac().isBlank()) {
            for (AdapterFacts.Nic nic: snapshot.nics()) if (current.mac().equalsIgnoreCase(nic.mac())) return nic;
        }
        return null;
    }

    // EL CLIENTE HACE LA DECISION AUTORITARIA JUSTO ANTES DEL UAC; LA OCUPACION DEL ORQUESTADOR ES SOLO INFORMATIVA
    private static String conflict(Target target, AdapterFacts.Nic nic, String ipv4, String gatewayV4) {
        boolean dad = false;
        for (Iphlp.IfRow row: Iphlp.interfaces()) {
            if (row.family() == 2 && row.ifIndex() == target.ifIndex()) {
                dad = row.dadTransmits() > 0;
                break;
            }
        }
        if (!dad) return "DAD IPv4 está deshabilitado; no es seguro aplicar la dirección";
        boolean current = false;
        for (var address: nic.unicastV4()) {
            if (!ipv4.equals(address.ip())) continue;
            if (address.duplicate()) return "Windows detectó que la IPv4 local está duplicada";
            current = true;
            break;
        }
        Iphlp.NeighborResolution resolution = Iphlp.resolveNeighbor(target.ifIndex(), ipv4);
        if (!resolution.checked() && !current)
            return "no se pudo verificar por ARP si la IPv4 asignada está libre (código " + resolution.code() + ')';
        if (!resolution.mac().isBlank() && !resolution.mac().equalsIgnoreCase(nic.mac()))
            return "IPv4 ocupada por " + resolution.mac() + "; no se abrió UAC";
        Iphlp.NeighborResolution gateway = Iphlp.resolveNeighbor(target.ifIndex(), gatewayV4);
        if (!gateway.checked())
            return "no se pudo verificar la puerta de enlace por ARP (código " + gateway.code() + ')';
        if (gateway.mac().isBlank()) return "la puerta de enlace IPv4 no responde por ARP";
        return null;
    }

    private static String detail(BatchResult result) {
        if (result.reason() != null && !result.reason().isBlank()) return result.reason();
        for (ApplyResult operation: result.results()) {
            if (!operation.ok() && operation.reason() != null && !operation.reason().isBlank())
                return operation.reason();
        }
        return result.committed() ? "aplicada" : result.reverted() ? "revertida" : "operación incompleta";
    }
}
