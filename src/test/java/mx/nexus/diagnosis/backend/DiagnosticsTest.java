package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.backend.result.IphlpRoute;
import mx.nexus.diagnosis.backend.result.IphlpUnicast;
import org.junit.jupiter.api.Test;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import static org.junit.jupiter.api.Assertions.*;

class DiagnosticsTest {
    @Test
    void loopbackRemainsLocalEvenWhenLatchedAdapterDisappears() {
        Diagnostics.select("missing-interface");
        try {
            var facts = new AdapterFacts.Snapshot(List.of(), null, List.of());
            var source = Diagnostics.source(facts, InetAddress.ofLiteral("127.0.0.1"));
            assertNull(source.address());
            assertEquals(-1, source.interfaceIndex());
        } finally { Diagnostics.select(""); }
    }

    @Test
    void selectionUsesStableGuidAndNeverFallsBackWhenAdapterDisappears() {
        var first = nic(4);
        var second = nic(9);
        var facts = new AdapterFacts.Snapshot(List.of(first, second), first, List.of());
        assertSame(first, Diagnostics.selected(facts, ""));
        assertSame(second, Diagnostics.selected(facts, "NIC-9"));
        assertThrows(IllegalArgumentException.class, () -> Diagnostics.selected(facts, "removed"));
    }

    @Test
    void socketRouteGuardRejectsAnotherAdapterEvenWithValidSource() {
        var first = nic(4);
        var second = nic(9);
        var destination = InetAddress.ofLiteral("2001:db8::1");
        var facts = new AdapterFacts.Snapshot(List.of(first, second), first,
                List.of(new IphlpRoute("::", 0, "fe80::1", 4, 1, false)));
        var interfaces = List.of(new Iphlp.IfRow(23, 4, 1500, 10, 1, 1000, false, false),
                new Iphlp.IfRow(23, 9, 1500, 10, 1, 1000, false, false));
        assertThrows(IllegalArgumentException.class, () -> Diagnostics.requireRoute(facts, destination,
                new Diagnostics.Source(9, InetAddress.ofLiteral("2001:db8::2")), interfaces));
        assertDoesNotThrow(() -> Diagnostics.requireRoute(facts, destination,
                new Diagnostics.Source(4, InetAddress.ofLiteral("2001:db8::2")), interfaces));
    }

    @Test
    void strongHostAllowsSecondaryDefaultWithHigherMetricAndRejectsWeakHost() {
        var first = nic(4);
        var second = nic(9);
        var destination = InetAddress.ofLiteral("2001:db8::1");
        var facts = new AdapterFacts.Snapshot(List.of(first, second), first, List.of(
                new IphlpRoute("::", 0, "fe80::1", 4, 1, false),
                new IphlpRoute("::", 0, "fe80::1", 9, 999, false)));
        var origin = new Diagnostics.Source(9, InetAddress.ofLiteral("2001:db8::2"));
        assertEquals(4, AdapterFacts.routeIfIndex(facts, destination.getHostAddress(), -1));
        assertDoesNotThrow(() -> Diagnostics.requireRoute(facts, destination, origin,
                List.of(new Iphlp.IfRow(23, 9, 1500, 10, 1, 1000, false, false))));
        assertThrows(IllegalArgumentException.class, () -> Diagnostics.requireRoute(facts, destination, origin,
                List.of(new Iphlp.IfRow(23, 9, 1500, 10, 1, 1000, false, true))));
        assertThrows(IllegalArgumentException.class, () -> Diagnostics.requireRoute(facts, destination, origin, List.of()));
        var unrelated = new AdapterFacts.Snapshot(List.of(first, second), first, List.of(
                new IphlpRoute("fe80::", 64, "::", 4, 1, false),
                new IphlpRoute("::", 0, "fe80::1", 9, 999, false)));
        assertDoesNotThrow(() -> Diagnostics.requireRoute(unrelated, destination, origin, List.of(
                new Iphlp.IfRow(23, 4, 1500, 10, 1, 1000, false, true),
                new Iphlp.IfRow(23, 9, 1500, 10, 1, 1000, false, false))));
    }

    @Test
    void selectedAdapterUsesIpv6IndexRatherThanItsIpv4Index() {
        var nic = new AdapterFacts.Nic("NIC", "", "", "nic-9", AdapterFacts.Category.ETHERNET,
                true, 6, 9, 19, 1000, 1000, 1500, 1500, 10, 10, false, "", "", List.of(),
                List.of(new IphlpUnicast("fe80::2", 64, 4, 4, 4)), List.of(), List.of(), "", "fe80::1", false, false);
        var facts = new AdapterFacts.Snapshot(List.of(nic), nic,
                List.of(new IphlpRoute("fe80::", 64, "::", 19, 1, false)));
        var destination = Diagnostics.scoped(InetAddress.ofLiteral("fe80::1"), 19);
        var source = Diagnostics.source(facts, destination, 9);
        assertEquals(19, source.interfaceIndex());
        assertEquals(19, ((Inet6Address) source.address()).getScopeId());
        assertDoesNotThrow(() -> Diagnostics.requireRoute(facts, destination, source,
                List.of(new Iphlp.IfRow(23, 19, 1500, 10, 1, 1000, false, false))));
    }

    @Test
    void loopbackDoesNotBorrowThePhysicalDefaultRouteSource() {
        var adapter = nic(4);
        var facts = new AdapterFacts.Snapshot(List.of(adapter), adapter, List.of(
                new IphlpRoute("::", 0, "fe80::1", 4, 1, false)));
        for (String literal: List.of("127.0.0.1", "127.0.1.2", "::1")) {
            var source = Diagnostics.source(facts, InetAddress.ofLiteral(literal));
            assertNull(source.address());
            assertEquals(-1, source.interfaceIndex());
        }
    }

    @Test
    void equivalentEchoSharesResultButInterfaceSourceTtlAndBudgetAreDistinct() {
        var cache = new ProbeCoordinator(20);
        var source = InetAddress.ofLiteral("192.168.1.2");
        var destination = InetAddress.ofLiteral("192.168.1.1");
        var calls = new AtomicInteger();
        Supplier<IcmpEcho.Reply> nativeCall = () -> new IcmpEcho.Reply(0, destination, calls.incrementAndGet());
        var first = Diagnostics.echo(cache, 3, source, destination, 128, 500, nativeCall);
        assertSame(first, Diagnostics.echo(cache, 3, source, destination, 128, 500, nativeCall));
        Diagnostics.echo(cache, 4, source, destination, 128, 500, nativeCall);
        Diagnostics.echo(cache, 3, InetAddress.ofLiteral("192.168.1.3"), destination, 128, 500, nativeCall);
        Diagnostics.echo(cache, 3, source, destination, 1, 500, nativeCall);
        Diagnostics.echo(cache, 3, source, destination, 128, 250, nativeCall);
        assertEquals(5, calls.get());
    }

    @Test
    void linkLocalZonesArePreservedAndMissingZoneUsesSelectedAdapter() {
        var address = InetAddress.ofLiteral("fe80::1");
        assertEquals(9, ((Inet6Address) Diagnostics.scoped(address, 9)).getScopeId());
        var scoped = Diagnostics.scoped(address, 7);
        assertSame(scoped, Diagnostics.scoped(scoped, 9));
        var global = InetAddress.ofLiteral("2001:db8::1");
        assertSame(global, Diagnostics.scoped(global, 9));
    }

    @Test
    void scopedDestinationSelectsItsInterfaceDespiteACompetingLinkLocalRoute() {
        var first = nic(4);
        var selected = nic(9);
        var facts = new AdapterFacts.Snapshot(List.of(first, selected), first, List.of(
                new IphlpRoute("fe80::", 64, "::", 4, 1, false), new IphlpRoute("fe80::", 64, "::", 9, 20, false)));
        var destination = Diagnostics.scoped(InetAddress.ofLiteral("fe80::1"), 9);
        var source = Diagnostics.source(facts, destination);
        assertEquals(9, source.interfaceIndex());
        assertEquals(9, ((Inet6Address) source.address()).getScopeId());
    }

    private static AdapterFacts.Nic nic(int index) {
        return new AdapterFacts.Nic("NIC " + index, "", "", "nic-" + index, AdapterFacts.Category.ETHERNET,
                true, 6, index, index, 1000, 1000, 1500, 1500, 10, 10, false, "", "", List.of(),
                List.of(new IphlpUnicast("fe80::2", 64, 4, 4, 4)), List.of(), List.of(), "", "fe80::1", false, false);
    }
}
