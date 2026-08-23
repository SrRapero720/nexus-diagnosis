package com.nexus.diagnosis.net;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import com.nexus.diagnosis.win.Etw;
import com.nexus.diagnosis.win.Wfp;

/**
 * Pruebas del formato binario de los payloads del helper profundo (WFP_FILTER_SUMMARY y ETW_SAMPLE): la
 * codificacion del helper y la decodificacion estricta del padre hacen ida y vuelta exacta, la lista de
 * proveedores se acota a {@link Wfp#MAX_PROVIDER_NAMES}, los nombres largos se recortan sin partir UTF-8, y un
 * payload malformado o corto se rechaza a null (el padre nunca confia ciego en lo que viene del proceso elevado).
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

    @Test
    void etwEventsRoundTrips() {
        List<Etw.IdCount> hist = List.of(new Etw.IdCount(1300, 42), new Etw.IdCount(1157, 7), new Etw.IdCount(10, 1));
        Etw.Events in = new Etw.Events(true, 0, 3005, 50, hist, false, 0, 0, 0, 0);
        Etw.Events out = DeepDiagnosis.decodeEtwEvents(Helper.encodeEtwEvents(in));
        assertNotNull(out);
        assertTrue(out.started());
        assertEquals(0, out.code());
        assertEquals(3005, out.elapsedMs());
        assertEquals(50, out.eventsSeen());
        assertFalse(out.mapped(), "el resumen simple no debe marcar el histograma como mapeado");
        assertEquals(hist.size(), out.histogram().size());
        for (int i = 0; i < hist.size(); i++) {
            assertEquals(hist.get(i).id(), out.histogram().get(i).id());
            assertEquals(hist.get(i).count(), out.histogram().get(i).count());
        }
    }

    @Test
    void etwEventsDeniedRoundTrips() {
        // SIN ELEVACION: StartTraceW DEVUELVE UN CODIGO WIN32 REAL Y EL HISTOGRAMA VA VACIO
        Etw.Events out = DeepDiagnosis.decodeEtwEvents(
                Helper.encodeEtwEvents(new Etw.Events(false, 5, 12, 0, List.of(), false, 0, 0, 0, 0)));
        assertNotNull(out);
        assertFalse(out.started());
        assertEquals(5, out.code());
        assertTrue(out.histogram().isEmpty());
        assertFalse(out.mapped());
    }

    @Test
    void etwEventsMappedRoundTrips() {
        // mapped=true ARRASTRA LOS CUATRO CONTADORES DERIVADOS SIN CAMBIAR LA TRAMA
        Etw.Events in = new Etw.Events(true, 0, 3000, 99, List.of(new Etw.IdCount(1300, 40)), true, 12, 3, 4, 1);
        Etw.Events out = DeepDiagnosis.decodeEtwEvents(Helper.encodeEtwEvents(in));
        assertNotNull(out);
        assertTrue(out.mapped());
        assertEquals(12, out.retrans());
        assertEquals(3, out.rstIn());
        assertEquals(4, out.rstOut());
        assertEquals(1, out.connFail());
    }

    @Test
    void etwEventsHistogramIsCapped() {
        // MAS IDS QUE EL TOPE: SOLO VIAJAN MAX_HISTOGRAM_IDS ENTRADAS Y EL DECODE ESTRICTO LAS ACEPTA
        List<Etw.IdCount> many = new ArrayList<>();
        for (int i = 0; i < Etw.MAX_HISTOGRAM_IDS + 40; i++) many.add(new Etw.IdCount(i, i + 1));
        Etw.Events out = DeepDiagnosis.decodeEtwEvents(
                Helper.encodeEtwEvents(new Etw.Events(true, 0, 3000, 5000, many, false, 0, 0, 0, 0)));
        assertNotNull(out);
        assertEquals(Etw.MAX_HISTOGRAM_IDS, out.histogram().size(), "the id histogram is capped to MAX_HISTOGRAM_IDS");
    }

    @Test
    void malformedEtwEventsPayloadRejected() {
        assertNull(DeepDiagnosis.decodeEtwEvents(null));
        assertNull(DeepDiagnosis.decodeEtwEvents(new byte[13]), "shorter than the fixed header is rejected");
        assertNull(DeepDiagnosis.decodeEtwEvents(new byte[14]), "missing the mandatory mapped flag is rejected");
        // histCount=2 PERO SIN LOS BYTES DE LAS ENTRADAS: RECHAZO
        byte[] truncated = new byte[14];
        truncated[13] = 2;
        assertNull(DeepDiagnosis.decodeEtwEvents(truncated));
        // histCount POR ENCIMA DEL TOPE: RECHAZO
        byte[] overCap = new byte[15];
        overCap[13] = (byte) (Etw.MAX_HISTOGRAM_IDS + 1);
        assertNull(DeepDiagnosis.decodeEtwEvents(overCap));
    }
}
