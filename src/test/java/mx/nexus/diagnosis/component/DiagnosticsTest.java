package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Route;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Prefix;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.data.Adapter;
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
            var facts = new Adapter.Snapshot(List.of(), null, List.of());
            var source = Diagnostics.source(facts, InetAddress.ofLiteral("127.0.0.1"));
            assertNull(source.address());
            assertEquals(-1, source.interfaceIndex());
        } finally { Diagnostics.select(""); }
    }

    @Test
    void selectionUsesStableGuidAndNeverFallsBackWhenAdapterDisappears() {
        var first = nic(4);
        var second = nic(9);
        var facts = new Adapter.Snapshot(List.of(first, second), first, List.of());
        assertSame(first, Diagnostics.selected(facts, ""));
        assertSame(second, Diagnostics.selected(facts, "NIC-9"));
        assertThrows(IllegalArgumentException.class, () -> Diagnostics.selected(facts, "removed"));
    }

    @Test
    void socketRouteGuardRejectsAnotherAdapterEvenWithValidSource() {
        var first = nic(4);
        var second = nic(9);
        var destination = InetAddress.ofLiteral("2001:db8::1");
        var facts = new Adapter.Snapshot(List.of(first, second), first,
                List.of(new Route(Prefix.parse("::/0"), Ip.parse("fe80::1"), 4, 1, false)));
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
        var facts = new Adapter.Snapshot(List.of(first, second), first, List.of(
                new Route(Prefix.parse("::/0"), Ip.parse("fe80::1"), 4, 1, false),
                new Route(Prefix.parse("::/0"), Ip.parse("fe80::1"), 9, 999, false)));
        var origin = new Diagnostics.Source(9, InetAddress.ofLiteral("2001:db8::2"));
        assertEquals(4, AdapterFacts.routeIfIndex(facts, Ip.of(destination), -1));
        assertDoesNotThrow(() -> Diagnostics.requireRoute(facts, destination, origin,
                List.of(new Iphlp.IfRow(23, 9, 1500, 10, 1, 1000, false, false))));
        assertThrows(IllegalArgumentException.class, () -> Diagnostics.requireRoute(facts, destination, origin,
                List.of(new Iphlp.IfRow(23, 9, 1500, 10, 1, 1000, false, true))));
        assertThrows(IllegalArgumentException.class, () -> Diagnostics.requireRoute(facts, destination, origin, List.of()));
        var unrelated = new Adapter.Snapshot(List.of(first, second), first, List.of(
                new Route(Prefix.parse("fe80::/64"), Ip.parse("::"), 4, 1, false),
                new Route(Prefix.parse("::/0"), Ip.parse("fe80::1"), 9, 999, false)));
        assertDoesNotThrow(() -> Diagnostics.requireRoute(unrelated, destination, origin, List.of(
                new Iphlp.IfRow(23, 4, 1500, 10, 1, 1000, false, true),
                new Iphlp.IfRow(23, 9, 1500, 10, 1, 1000, false, false))));
    }

    @Test
    void selectedAdapterUsesIpv6IndexRatherThanItsIpv4Index() {
        var nic = new Adapter("NIC", "", null, "nic-9", Adapter.Category.ETHERNET,
                true, 6, 9, 19, 1000, 1000, 1500, 1500, 10, 10, false, null, "", List.of(),
                List.of(new AssignedIp(Ip.parse("fe80::2"), 64, 4, 4, 4)), List.of(), List.of(), null, Ip.parse("fe80::1"), false, false);
        var facts = new Adapter.Snapshot(List.of(nic), nic,
                List.of(new Route(Prefix.parse("fe80::/64"), Ip.parse("::"), 19, 1, false)));
        var destination = Ip.parse("fe80::1").zoned(19).inet();
        var source = Diagnostics.source(facts, destination, 9);
        assertEquals(19, source.interfaceIndex());
        assertEquals(19, ((Inet6Address) source.address()).getScopeId());
        assertDoesNotThrow(() -> Diagnostics.requireRoute(facts, destination, source,
                List.of(new Iphlp.IfRow(23, 19, 1500, 10, 1, 1000, false, false))));
    }

    @Test
    void loopbackDoesNotBorrowThePhysicalDefaultRouteSource() {
        var adapter = nic(4);
        var facts = new Adapter.Snapshot(List.of(adapter), adapter, List.of(
                new Route(Prefix.parse("::/0"), Ip.parse("fe80::1"), 4, 1, false)));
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
    void linkLocalZonesArePreservedAndOnlyLinkScopedAddressesTakeOne() {
        Ip address = Ip.parse("fe80::1");
        assertEquals(9, ((Inet6Address) address.zoned(9).inet()).getScopeId());
        Ip scoped = address.zoned(7);
        assertSame(scoped, scoped.zoned(9));
        Ip global = Ip.parse("2001:db8::1");
        assertSame(global, global.zoned(9));
        assertEquals(9, Ip.ALL_NODES.zoned(9).zone());
    }

    @Test
    void scopedDestinationSelectsItsInterfaceDespiteACompetingLinkLocalRoute() {
        var first = nic(4);
        var selected = nic(9);
        var facts = new Adapter.Snapshot(List.of(first, selected), first, List.of(
                new Route(Prefix.parse("fe80::/64"), Ip.parse("::"), 4, 1, false), new Route(Prefix.parse("fe80::/64"), Ip.parse("::"), 9, 20, false)));
        var destination = Ip.parse("fe80::1").zoned(9).inet();
        var source = Diagnostics.source(facts, destination);
        assertEquals(9, source.interfaceIndex());
        assertEquals(9, ((Inet6Address) source.address()).getScopeId());
    }

    private static Adapter nic(int index) {
        return new Adapter("NIC " + index, "", null, "nic-" + index, Adapter.Category.ETHERNET,
                true, 6, index, index, 1000, 1000, 1500, 1500, 10, 10, false, null, "", List.of(),
                List.of(new AssignedIp(Ip.parse("fe80::2"), 64, 4, 4, 4)), List.of(), List.of(), null, Ip.parse("fe80::1"), false, false);
    }
}
