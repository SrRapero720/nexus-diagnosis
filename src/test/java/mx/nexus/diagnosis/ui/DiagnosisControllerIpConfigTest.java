package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.ui.dialogs.IpConfigDialog;

import mx.nexus.diagnosis.backend.AdapterFacts;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DiagnosisControllerIpConfigTest {
    @Test
    void equivalentIpv6DnsConfirmTheTransactionDespiteDifferentTextFormatting() throws Exception {
        AdapterFacts.Nic nic = nic(List.of("1.1.1.1"), List.of("2606:4700:4700:0:0:0:0:1111"));
        assertTrue(matches(nic, request(List.of("1.1.1.1", "2606:4700:4700::1111"), false)));
    }

    @Test
    void missingOrDifferentDnsCannotConfirmTheTransaction() throws Exception {
        AdapterFacts.Nic nic = nic(List.of("1.1.1.1"), List.of("2606:4700:4700::1001"));
        assertFalse(matches(nic, request(List.of("1.1.1.1", "2606:4700:4700::1111"), false)));
        assertFalse(matches(nic, request(List.of("8.8.8.8"), false)));
        assertFalse(matches(nic(List.of(), List.of()), request(List.of("1.1.1.1"), false)));
    }

    @Test
    void automaticDnsRequireAnObservedResolver() throws Exception {
        assertFalse(matches(nic(List.of(), List.of()), request(List.of(), true)));
        assertTrue(matches(nic(List.of(), List.of("fe80::1")), request(List.of(), true)));
    }

    private static boolean matches(AdapterFacts.Nic nic, IpConfigDialog.Request request) throws Exception {
        Method method = DiagnosisController.class.getDeclaredMethod("networkMatches", AdapterFacts.Nic.class,
                IpConfigDialog.Request.class, String.class);
        method.setAccessible(true);
        return (boolean) method.invoke(null, nic, request, "");
    }

    private static IpConfigDialog.Request request(List<String> dns, boolean automatic) {
        return new IpConfigDialog.Request(false, true, "", 24, "", true, automatic, dns,
                false, "", 10, false, "", 0, "", false, true);
    }

    private static AdapterFacts.Nic nic(List<String> v4, List<String> v6) {
        return new AdapterFacts.Nic("Ethernet", "Test adapter", "00:11:22:33:44:55", "test-adapter",
                AdapterFacts.Category.ETHERNET, true, 6, 7, 7, 1000, 1000, 1500, 1500, 10, 10,
                true, "192.168.1.1", "", List.of(), List.of(), v4, v6, "192.168.1.1", "fe80::1", false, false);
    }
}
