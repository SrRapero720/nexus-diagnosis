package com.nexus.diagnosis.net;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class IpToolsTest {
    @Test
    void ipv4ComparatorUsesNumericAddressOrder() {
        List<String> addresses = new ArrayList<>(List.of(
                "192.168.1.100", "unknown", "192.168.1.9", "192.168.1.254",
                "192.168.1.2", "192.168.1.20", "192.168.1.10", "192.168.1.1"));

        addresses.sort(IpTools::compareV4);

        assertEquals(List.of("192.168.1.1", "192.168.1.2", "192.168.1.9", "192.168.1.10",
                "192.168.1.20", "192.168.1.100", "192.168.1.254", "unknown"), addresses);
    }
}
