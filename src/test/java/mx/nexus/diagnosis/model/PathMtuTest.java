package mx.nexus.diagnosis.model;

import mx.nexus.diagnosis.nativebridge.Iphlp;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class PathMtuTest {
    @Test
    void pmtuBelongsToSourceAndInterfaceRatherThanAdapterLinkMtu() {
        var paths = new Iphlp.PathSnapshot(true, List.of(
                new Iphlp.IpPath(4, "192.168.1.2", "1.1.1.1", "192.168.1.1", 1492, true),
                new Iphlp.IpPath(4, "192.168.1.3", "8.8.8.8", "192.168.1.1", 1280, true),
                new Iphlp.IpPath(9, "192.168.1.2", "9.9.9.9", "192.168.1.1", 1400, true)));
        var first = IpAddress.observed("192.168.1.2").pathMtu(4, paths);
        assertEquals(1492, first.minimum());
        assertTrue(first.exactSource());
        assertEquals(1400, IpAddress.observed("192.168.1.2").pathMtu(9, paths).minimum());
        var mapping = IpAddress.observed("203.0.113.20").pathMtu(4, paths);
        assertEquals(1280, mapping.minimum());
        assertFalse(mapping.exactSource());
        assertEquals(2, mapping.destinations());
    }

    @Test
    void missingEvidenceNeverBecomesAnAssumed1500BytePath() {
        var ip = IpAddress.observed("192.168.1.2");
        assertNull(ip.pathMtu(4, new Iphlp.PathSnapshot(false, List.of())));
        assertNull(ip.pathMtu(4, new Iphlp.PathSnapshot(true, List.of())));
        assertNull(ip.pathMtu(4, new Iphlp.PathSnapshot(true, List.of(
                new Iphlp.IpPath(4, "192.168.1.2", "192.168.1.1", "192.168.1.1", 1500, true)))));
    }
}
