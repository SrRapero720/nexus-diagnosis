package com.nexus.diagnosis.nexus;

import com.nexus.diagnosis.net.NetConfig;
import com.nexus.diagnosis.net.NetConfig.Apply;
import com.nexus.diagnosis.net.HelperProtocol.Op;

import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class NexusApplyTest {
    @Test
    void buildsExplicitAutomaticDnsOperationWhenAssignmentHasNoServers() {
        Assignment assignment = new Assignment(UUID.randomUUID(), 7, "client", "192.168.50.20", 24,
                "192.168.50.1", "fe80::14", "", 0, false, List.of(), List.of());

        List<Apply> operations = NexusApply.operations(new NetConfig.Target(12,
                "{01234567-89AB-CDEF-0123-456789ABCDEF}"), assignment, "client");

        Apply dns = operations.stream().filter(operation -> operation.op() == Op.SET_DNS).findFirst().orElseThrow();
        assertEquals(List.of(), dns.dns());
    }
}
