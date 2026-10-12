package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.ui.dialogs.IpConfigDialog;
import mx.nexus.diagnosis.data.Adapter;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DiagnosisControllerIpConfigTest {
    @Test
    void equivalentIpv6DnsConfirmTheTransactionDespiteDifferentTextFormatting() throws Exception {
        Adapter nic = nic(List.of("1.1.1.1"), List.of("2606:4700:4700:0:0:0:0:1111"));
        assertTrue(matches(nic, request(List.of("1.1.1.1", "2606:4700:4700::1111"), false)));
    }

    @Test
    void missingOrDifferentDnsCannotConfirmTheTransaction() throws Exception {
        Adapter nic = nic(List.of("1.1.1.1"), List.of("2606:4700:4700::1001"));
        assertFalse(matches(nic, request(List.of("1.1.1.1", "2606:4700:4700::1111"), false)));
        assertFalse(matches(nic, request(List.of("8.8.8.8"), false)));
        assertFalse(matches(nic(List.of(), List.of()), request(List.of("1.1.1.1"), false)));
    }

    @Test
    void automaticDnsRequireAnObservedResolver() throws Exception {
        assertFalse(matches(nic(List.of(), List.of()), request(List.of(), true)));
        assertTrue(matches(nic(List.of(), List.of("fe80::1")), request(List.of(), true)));
    }

    private static boolean matches(Adapter nic, IpConfigDialog.Request request) throws Exception {
        Method method = DiagnosisController.class.getDeclaredMethod("networkMatches", Adapter.class,
                IpConfigDialog.Request.class, Ip.class);
        method.setAccessible(true);
        return (boolean) method.invoke(null, nic, request, null);
    }

    private static IpConfigDialog.Request request(List<String> dns, boolean automatic) {
        return new IpConfigDialog.Request(false, true, null, null, true, automatic, dns.stream().map(Ip::parse).toList(),
                false, null, 10, false, null, "", false, true);
    }

    private static Adapter nic(List<String> v4, List<String> v6) {
        return new Adapter("Ethernet", "Test adapter", Mac.parse("00:11:22:33:44:55"), "test-adapter",
                Adapter.Category.ETHERNET, true, 6, 7, 7, 1000, 1000, 1500, 1500, 10, 10,
                true, Ip.parse("192.168.1.1"), "", List.of(), List.of(), v4.stream().map(Ip::parse).toList(), v6.stream().map(Ip::parse).toList(),
                Ip.parse("192.168.1.1"), Ip.parse("fe80::1"), false, false);
    }
}
