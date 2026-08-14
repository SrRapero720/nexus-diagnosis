package com.nexus.diagnosis.net;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pruebas del formato binario de los payloads X7b (WFP_FILTER_SUMMARY y ETW_SAMPLE): la codificacion del helper
 * y la decodificacion estricta del padre hacen ida y vuelta exacta, la lista de proveedores se acota a
 * {@link Wfp#MAX_PROVIDER_NAMES}, los nombres largos se recortan sin partir UTF-8, y un payload malformado o corto
 * se rechaza a null (el padre nunca confia ciego en lo que viene del proceso elevado).
 */
class DeepPayloadCodecTest {

    @Test
    void filterSummaryRoundTrips() {
        Wfp.FilterSummary in = new Wfp.FilterSummary(true, 0, 137, 12, false,
                List.of(new Wfp.ProviderBlock("(no provider)", 5),
                        new Wfp.ProviderBlock("Microsoft Corporation", 4),
                        new Wfp.ProviderBlock("Some Firewall Vendor", 3)), 3);
        Wfp.FilterSummary out = DeepDiagnosis.decodeFilters(Helper.encodeFilters(in));
        assertEquals(in.opened(), out.opened());
        assertEquals(in.code(), out.code());
        assertEquals(in.total(), out.total());
        assertEquals(in.blocking(), out.blocking());
        assertEquals(in.capped(), out.capped());
        assertEquals(in.providers().size(), out.providers().size());
        for (int i = 0; i < in.providers().size(); i++) {
            assertEquals(in.providers().get(i).name(), out.providers().get(i).name());
            assertEquals(in.providers().get(i).blocking(), out.providers().get(i).blocking());
        }
    }

    @Test
    void filterSummaryNotOpenedCarriesCode() {
        Wfp.FilterSummary out = DeepDiagnosis.decodeFilters(
                Helper.encodeFilters(new Wfp.FilterSummary(false, 5, 0, 0, false, List.of(), 0)));
        assertFalse(out.opened());
        assertEquals(5, out.code());
        assertTrue(out.providers().isEmpty());
    }

    @Test
    void providerListIsCappedButCountIsPreserved() {
        // 10 PROVEEDORES DISTINTOS: SOLO SE EMITEN MAX_PROVIDER_NAMES NOMBRES, PERO providerCount REFLEJA EL TOTAL
        List<Wfp.ProviderBlock> many = new ArrayList<>();
        for (int i = 0; i < 10; i++) many.add(new Wfp.ProviderBlock("Provider-" + i, i + 1));
        Wfp.FilterSummary out = DeepDiagnosis.decodeFilters(
                Helper.encodeFilters(new Wfp.FilterSummary(true, 0, 500, 55, true, many, many.size())));
        assertEquals(Wfp.MAX_PROVIDER_NAMES, out.providers().size(), "names are capped to MAX_PROVIDER_NAMES");
        assertEquals(10, out.providerTotal(), "the real provider count survives the name cap");
        assertTrue(out.capped());
        assertEquals("Provider-0", out.providers().get(0).name());
    }

    @Test
    void longProviderNameTruncatedWithoutSplittingUtf8() {
        // NOMBRE CON UN CHAR MULTIBYTE JUSTO EN EL LIMITE: EL RECORTE NO DEBE PARTIR LA SECUENCIA UTF-8
        String name = "á".repeat(50);   // 100 BYTES UTF-8, POR ENCIMA DEL TOPE DE 64
        Wfp.FilterSummary out = DeepDiagnosis.decodeFilters(Helper.encodeFilters(
                new Wfp.FilterSummary(true, 0, 1, 1, false, List.of(new Wfp.ProviderBlock(name, 1)), 1)));
        String got = out.providers().get(0).name();
        assertTrue(got.getBytes(StandardCharsets.UTF_8).length <= Wfp.MAX_PROVIDER_NAME_BYTES);
        assertTrue(name.startsWith(got), "the truncated name is a clean prefix of the original");
    }

    @Test
    void malformedFilterPayloadRejected() {
        assertNull(DeepDiagnosis.decodeFilters(null));
        assertNull(DeepDiagnosis.decodeFilters(new byte[10]), "a payload shorter than the fixed header is rejected");
        // nameCount=1 PERO SIN LOS BYTES DE LA ENTRADA: RECHAZO
        byte[] truncated = new byte[17];
        truncated[16] = 1;   // nameCount = 1
        truncated[14] = 0;
        truncated[15] = 1;   // providerCount = 1 (>= nameCount)
        assertNull(DeepDiagnosis.decodeFilters(truncated));
    }

    @Test
    void etwSampleRoundTrips() {
        Etw.Sample in = new Etw.Sample(true, true, 0, 2503, 8, 21, 3, 17);
        Etw.Sample out = DeepDiagnosis.decodeEtw(Helper.encodeEtw(in));
        assertEquals(in.started(), out.started());
        assertEquals(in.providerEnabled(), out.providerEnabled());
        assertEquals(in.code(), out.code());
        assertEquals(in.elapsedMs(), out.elapsedMs());
        assertEquals(in.numberOfBuffers(), out.numberOfBuffers());
        assertEquals(in.buffersWritten(), out.buffersWritten());
        assertEquals(in.eventsLost(), out.eventsLost());
        assertEquals(in.realtimeLost(), out.realtimeLost());
    }

    @Test
    void etwDeniedSampleRoundTrips() {
        Etw.Sample out = DeepDiagnosis.decodeEtw(Helper.encodeEtw(new Etw.Sample(false, false, 5, 0, 0, 0, 0, 0)));
        assertFalse(out.started());
        assertEquals(5, out.code());
    }

    @Test
    void malformedEtwPayloadRejected() {
        assertNull(DeepDiagnosis.decodeEtw(null));
        assertNull(DeepDiagnosis.decodeEtw(new byte[25]), "a payload shorter than 26 bytes is rejected");
    }
}
