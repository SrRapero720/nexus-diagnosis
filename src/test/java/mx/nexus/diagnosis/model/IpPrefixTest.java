package mx.nexus.diagnosis.model;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class IpPrefixTest {
    @Test
    void prefixKeepsItsFamilyAndSupportsHostRoutesAndBoundaryLengths() {
        var prefix = new IpPrefix("192.168.1.99", 24);
        assertEquals("192.168.1.0/24", prefix.cidr());
        assertTrue(prefix.contains("192.168.1.255"));
        assertFalse(prefix.contains("192.168.2.1"));
        assertFalse(prefix.contains("2001:db8::1"));
        assertTrue(prefix.contains("::ffff:c0a8:101"));
        assertTrue(new IpPrefix("0.0.0.0", 0).contains("8.8.8.8"));
        assertFalse(new IpPrefix("192.168.1.1", 32).contains("192.168.1.2"));
        assertTrue(new IpPrefix("2001:db8:1234::a", 64).contains("2001:db8:1234::ffff"));
        assertFalse(new IpPrefix("2001:db8:1234::a", 64).contains("2001:db8:1235::1"));
        assertThrows(IllegalArgumentException.class, () -> new IpPrefix("192.168.1.1", 33));
    }

    @Test
    void addressesPreserveUnknownAssignmentScopeAndObservedPrefix() {
        assertEquals(IpAddress.Scope.PRIVATE, IpAddress.observed("fd00::1").scope());
        assertEquals(IpAddress.Scope.LINK, IpAddress.observed("fe80::1%9").scope());
        assertTrue(IpAddress.observed("fe80::1%9").value().endsWith("%9"));
        assertEquals(IpAddress.Scope.SHARED, IpAddress.observed("100.64.1.1").scope());
        assertEquals(IpAddress.Scope.GLOBAL, IpAddress.observed("2001:4860::1").scope());
        assertNull(IpAddress.observed("192.168.1.1").prefix());
        assertEquals(IpAddress.Assignment.UNKNOWN, IpAddress.observed("192.168.1.1").assignment());
    }
}
