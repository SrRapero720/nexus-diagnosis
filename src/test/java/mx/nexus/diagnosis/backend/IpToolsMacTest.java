package mx.nexus.diagnosis.backend;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IpToolsMacTest {
    @Test
    void relatedMacRecognizesAnErStyleFamily() {
        assertTrue(IpTools.relatedMac("00:11:22:33:44:55", "00:11:22:33:44:56"));
        assertTrue(IpTools.relatedMac("00-11-22-33-44-55", "00-11-22-33-AA-BB"));
    }

    @Test
    void relatedMacRejectsDifferentFourthOctetAndIdenticalAddresses() {
        assertFalse(IpTools.relatedMac("00:11:22:33:44:55", "00:11:22:22:44:56"));
        assertFalse(IpTools.relatedMac("00:11:22:33:44:55", "00:11:22:33:44:55"));
    }

    @Test
    void relatedMacRejectsInvalidBroadcastZeroAndMulticastValues() {
        assertFalse(IpTools.relatedMac("00:11:22:33:44:55", "00:11:22:33:44"));
        assertFalse(IpTools.relatedMac("00:00:00:00:00:00", "00:00:00:00:00:01"));
        assertFalse(IpTools.relatedMac("FF:FF:FF:FF:FF:FF", "FF:FF:FF:FF:FF:FE"));
        assertFalse(IpTools.relatedMac("01:11:22:33:44:55", "01:11:22:33:44:56"));
    }
}
