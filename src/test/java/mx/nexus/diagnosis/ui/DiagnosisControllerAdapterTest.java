package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.backend.HelperProtocol;
import mx.nexus.diagnosis.backend.HelperProtocol.Channel;
import mx.nexus.diagnosis.backend.HelperProtocol.Request;
import mx.nexus.diagnosis.backend.HelperProtocol.Status;
import mx.nexus.diagnosis.backend.NetConfig;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static mx.nexus.diagnosis.backend.HelperProtocol.Op.SET_ADAPTER_SETTINGS;
import static mx.nexus.diagnosis.backend.HelperProtocol.Status.BAD_REQUEST;
import static mx.nexus.diagnosis.backend.HelperProtocol.Status.ERROR;
import static mx.nexus.diagnosis.backend.HelperProtocol.Status.OK;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DiagnosisControllerAdapterTest {
    @Test
    void sendsOneAdapterSettingsRequestWithTheOriginalEditAndAcceptsConfirmedApplication() throws Exception {
        AdapterDriver.Edit edit = new AdapterDriver.Edit(
                new NetConfig.Target(7, "{12345678-1234-1234-1234-123456789ABC}"),
                "PCI\\VEN_1234&DEV_5678", List.of(new AdapterDriver.Change("*SpeedDuplex", List.of("0"), List.of("6"))), true);
        byte[] payload = AdapterDriver.encode(edit);
        AdapterDriver.Result confirmed = new AdapterDriver.Result(true, false, false, "Ajustes aplicados.");
        MemoryChannel channel = response(OK, AdapterDriver.encode(confirmed));

        assertEquals(confirmed, DiagnosisController.exchangeAdapterSettings(channel, payload));

        MemoryChannel sent = new MemoryChannel(channel.written.toByteArray());
        Request request = HelperProtocol.readRequest(sent);
        assertNotNull(request);
        assertEquals(SET_ADAPTER_SETTINGS, request.op());
        assertArrayEquals(payload, request.payload());
        assertEquals(edit, AdapterDriver.decodeEdit(request.payload()));
        assertNull(HelperProtocol.readRequest(sent));
    }

    @Test
    void preservesRestartRequirementAfterConfirmedApplication() throws Exception {
        AdapterDriver.Result confirmed = new AdapterDriver.Result(true, false, true, "Reinicia el adaptador.");
        assertEquals(confirmed, DiagnosisController.exchangeAdapterSettings(response(OK, AdapterDriver.encode(confirmed)), new byte[0]));
    }

    @Test
    void preservesConfirmedRollbackAndFailureReason() throws Exception {
        AdapterDriver.Result reverted = new AdapterDriver.Result(false, true, false, "El controlador rechazó el valor; cambios revertidos.");
        assertEquals(reverted, DiagnosisController.exchangeAdapterSettings(response(ERROR, AdapterDriver.encode(reverted)), new byte[0]));
    }

    @Test
    void preservesUnconfirmedRollbackWithoutInventingSuccess() throws Exception {
        AdapterDriver.Result failed = new AdapterDriver.Result(false, false, true, "No se pudo verificar la reversión.");
        assertEquals(failed, DiagnosisController.exchangeAdapterSettings(response(ERROR, AdapterDriver.encode(failed)), new byte[0]));
    }

    @Test
    void contradictoryProtocolAndResultStatusesAreUncertain() throws Exception {
        for (Status status: List.of(OK, ERROR)) {
            AdapterDriver.Result contradictory = new AdapterDriver.Result(status == ERROR, status == OK, false, "Resultado contradictorio.");
            AdapterDriver.Result result = DiagnosisController.exchangeAdapterSettings(response(status, AdapterDriver.encode(contradictory)), new byte[0]);
            assertUncertain(result);
            assertTrue(result.reason().contains("no confirmó"));
        }
    }

    @Test
    void malformedPayloadCannotConfirmApplicationOrRollback() throws Exception {
        for (String malformed: List.of("not-json", "{}", "{\"applied\":\"true\",\"reverted\":false,\"restartRequired\":false}")) {
            for (Status status: List.of(OK, ERROR)) {
                AdapterDriver.Result result = DiagnosisController.exchangeAdapterSettings(
                        response(status, malformed.getBytes(StandardCharsets.UTF_8)), new byte[0]);
                assertUncertain(result);
                assertTrue(result.reason().contains("no confirmó"));
            }
        }
    }

    @Test
    void rejectedRequestKeepsTheHelperReasonWithoutReportingAnAppliedEdit() throws Exception {
        String reason = "La identidad del adaptador cambió.";
        AdapterDriver.Result result = DiagnosisController.exchangeAdapterSettings(
                response(BAD_REQUEST, reason.getBytes(StandardCharsets.UTF_8)), new byte[0]);
        assertUncertain(result);
        assertEquals(reason, result.reason());
    }

    @Test
    void unsupportedAndUnknownStatusesCannotConfirmAnAppliedPayload() throws Exception {
        byte[] payload = AdapterDriver.encode(new AdapterDriver.Result(true, false, false, "No debe aceptarse."));
        for (Status status: List.of(Status.UNKNOWN_OP, Status.UNAUTHORIZED, Status.REQUIRES_ELEVATION))
            assertUncertain(DiagnosisController.exchangeAdapterSettings(response(status, payload), new byte[0]));
        assertUncertain(DiagnosisController.exchangeAdapterSettings(new MemoryChannel(new byte[]{0x4e, 1, 99, 0, 0}), new byte[0]));
    }

    @Test
    void cleanEofAndTruncatedResponsesLeaveTheFinalStateUncertain() {
        for (byte[] frame: List.of(new byte[0], new byte[]{0x4e, 1}, new byte[]{0x4e, 1, 0, 0, 2, 1}))
            assertUncertain(DiagnosisController.exchangeAdapterSettings(new MemoryChannel(frame), new byte[0]));
    }

    @Test
    void readAndWriteFailuresAreReturnedAsUncertainResults() {
        for (boolean failWrite: List.of(false, true)) {
            Channel channel = new Channel() {
                @Override
                public void writeAll(byte[] src, int off, int len) throws IOException {
                    if (failWrite) throw new IOException("broken pipe");
                }

                @Override
                public boolean readFully(byte[] dst, int off, int len) throws IOException {
                    throw new IOException("broken pipe");
                }
            };
            AdapterDriver.Result result = DiagnosisController.exchangeAdapterSettings(channel, new byte[0]);
            assertUncertain(result);
            assertTrue(result.reason().contains("Se perdió la comunicación"));
            assertTrue(result.reason().contains("broken pipe"));
        }
    }

    private static void assertUncertain(AdapterDriver.Result result) {
        assertNotNull(result);
        assertFalse(result.applied());
        assertFalse(result.reverted());
        assertTrue(result.restartRequired());
        assertFalse(result.reason().isBlank());
    }

    private static MemoryChannel response(Status status, byte[] payload) throws IOException {
        MemoryChannel frame = new MemoryChannel(new byte[0]);
        HelperProtocol.writeResponse(frame, status, payload);
        return new MemoryChannel(frame.written.toByteArray());
    }

    private static final class MemoryChannel implements Channel {
        private final ByteArrayInputStream incoming;
        private final ByteArrayOutputStream written = new ByteArrayOutputStream();

        private MemoryChannel(byte[] response) {
            incoming = new ByteArrayInputStream(response);
        }

        @Override
        public void writeAll(byte[] src, int off, int len) {
            written.write(src, off, len);
        }

        @Override
        public boolean readFully(byte[] dst, int off, int len) throws IOException {
            int read = incoming.read(dst, off, len);
            if (read < 0) return false;
            if (read != len) throw new IOException("Truncated in-memory response");
            return true;
        }
    }
}
