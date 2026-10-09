package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.NexusBootstrap;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import mx.nexus.diagnosis.backend.HelperProtocol.Op;
import mx.nexus.diagnosis.backend.HelperProtocol.Response;
import mx.nexus.diagnosis.backend.HelperProtocol.Status;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static mx.nexus.diagnosis.config.Timing.ETW_EVENTS;
import static mx.nexus.diagnosis.config.Timing.ETW_SAMPLE;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Wfp;

// PRUEBA DOS PROCESOS SIN ELEVAR: AUTENTICA EL PID LEGÍTIMO Y RECHAZA IMPOSTORES HASTA VENCER EL PLAZO.
// EL ENLACE ENTRE PROCESOS CON DISTINTA ELEVACIÓN REQUIERE UAC Y SE COMPRUEBA MANUALMENTE.
class HelperPipeTest {

    // LANZA EL MISMO BINARIO EN MODO HELPER CON EL JUEGO COMPLETO DE INTERRUPTORES; SIN elevacion, SIN UAC
    private static Process spawnHelper(HelperPipe.Server server) throws Exception {
        String javaBin = System.getProperty("java.home") + File.separator + "bin" + File.separator + "java.exe";
        List<String> cmd = new ArrayList<>();
        cmd.add(javaBin);
        cmd.add("--enable-native-access=ALL-UNNAMED");
        cmd.add("-cp");
        cmd.add(System.getProperty("java.class.path"));
        cmd.add(NexusBootstrap.class.getName());
        cmd.add("--helper=" + server.id());
        cmd.add("--token=" + server.token());
        cmd.add("--parent=" + ProcessHandle.current().pid());
        return new ProcessBuilder(cmd)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start();
    }

    private static void kill(Process p) {
        if (p == null) return;
        p.destroyForcibly();
        try {
            p.waitFor(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Test
    @Timeout(60)
    void genuinePeerAcceptedAndProtocolRoundTrips() throws Exception {
        assumeTrue(HelperPipe.available(), "named pipe not bound (non-Windows?)");
        HelperPipe.Server server = HelperPipe.create();
        assertNotNull(server, "the parent must bind the endpoint before launching");
        Process child = null;
        try {
            child = spawnHelper(server);
            // EL PID ESPERADO ES EL DEL PROCESO LANZADO; GetNamedPipeClientProcessId DEBE COINCIDIR
            HelperPipe.Peer peer = server.accept(child.pid(), 20_000);
            assertNotNull(peer, "the genuine peer (matching PID) must be accepted");
            try {
                // EL HELPER RETA PRIMERO: SIN RESPONDER LA PRUEBA NO SIRVE NINGUNA OPERACION
                assertTrue(HelperProtocol.answerChallenge(peer, server.token()), "the parent must answer the challenge");
                HelperProtocol.writeRequest(peer, Op.PING, null);
                Response pong = HelperProtocol.readResponse(peer);
                assertNotNull(pong, "helper must answer PING");
                assertEquals(Status.OK, pong.status(), "PING must be OK");
                // OPERACION REAL DE EXTREMO A EXTREMO (AMBOS SIN ELEVAR): DEVUELVE opened+code EN 5 BYTES
                HelperProtocol.writeRequest(peer, Op.WFP_ENGINE_PROBE, null);
                Response wfp = HelperProtocol.readResponse(peer);
                assertNotNull(wfp, "helper must answer the WFP probe");
                assertEquals(5, wfp.payload().length, "WFP payload is opened(1)+code(4)");

                // RESUMEN DE FILTROS ALE: PAYLOAD VARIABLE, DECODE ESTRICTO DEL PADRE HACE ROUND-TRIP
                HelperProtocol.writeRequest(peer, Op.WFP_FILTER_SUMMARY, null);
                Response fs = HelperProtocol.readResponse(peer);
                assertNotNull(fs, "helper must answer the WFP filter summary");
                Wfp.FilterSummary filters = DeepDiagnosis.decodeFilters(fs.payload());
                assertNotNull(filters, "the filter summary payload must decode");

                // MUESTRA ETW ACOTADA: PAYLOAD FIJO DE 26 BYTES; SIN ELEVAR StartTraceW DENIEGA (started=false)
                HelperProtocol.writeRequest(peer, Op.ETW_SAMPLE, Json.write(Map.of(ETW_SAMPLE.key(),
                        ETW_SAMPLE.initial())).getBytes(StandardCharsets.UTF_8));
                Response es = HelperProtocol.readResponse(peer);
                assertNotNull(es, "helper must answer the ETW sample");
                assertEquals(Status.OK, es.status(), "ETW sample always replies OK; the verdict is in the payload");
                Etw.Sample sample = DeepDiagnosis.decodeEtw(es.payload());
                assertNotNull(sample, "the ETW sample payload must decode");

                // RESUMEN DE EVENTOS ETW POR EL CANAL REAL: DISPATCH DEL HELPER + DECODE ESTRICTO HACEN ROUND-TRIP
                HelperProtocol.writeRequest(peer, Op.ETW_EVENTS, Json.write(Map.of(ETW_EVENTS.key(),
                        ETW_EVENTS.initial())).getBytes(StandardCharsets.UTF_8));
                Response ev = HelperProtocol.readResponse(peer);
                assertNotNull(ev, "helper must answer the ETW events");
                assertEquals(Status.OK, ev.status(), "ETW events always replies OK; the verdict is in the payload");
                Etw.Events events = DeepDiagnosis.decodeEtwEvents(ev.payload());
                assertNotNull(events, "the ETW events payload must decode");
                // SIN ELEVAR EL CONSUMIDOR NO ARRANCA: mapped SE PONE EXACTAMENTE CUANDO CORRIO (AQUI, false)
                assertEquals(events.started(), events.mapped(), "mapped is set exactly when the consumer ran");

                // AUDITORIA DE PUENTE: AUN SIN ELEVACION RESPONDE CON UNKNOWN ESTRUCTURADO, NO CON UN VERDE FALSO
                HelperProtocol.writeRequest(peer, Op.BRIDGE_AUDIT, null);
                Response bridgeResponse = HelperProtocol.readResponse(peer);
                assertNotNull(bridgeResponse, "helper must answer the bridge audit");
                assertEquals(Status.OK, bridgeResponse.status());
                BridgeAudit.Audit bridge = BridgeAudit.decode(bridgeResponse.payload());
                assertNotNull(bridge, "the bridge audit payload must decode");
                assertEquals(BridgeAudit.Verdict.UNKNOWN, bridge.verdict());
            } finally {
                peer.close();
            }
        } finally {
            kill(child);
            server.close();
        }
    }

    @Test
    @Timeout(60)
    void impostorRejectedWhileListenerKeepsAcceptingUntilDeadline() throws Exception {
        assumeTrue(HelperPipe.available(), "named pipe not bound (non-Windows?)");
        HelperPipe.Server server = HelperPipe.create();
        assertNotNull(server);
        Process impostor = null;
        try {
            impostor = spawnHelper(server);
            // SE ESPERA UN PID QUE NUNCA SE CONECTA (EL PROPIO JVM DE PRUEBAS): EL IMPOSTOR NO PUEDE COINCIDIR
            long neverConnects = ProcessHandle.current().pid();
            HelperPipe.Peer peer = server.accept(neverConnects, 12_000);
            assertNull(peer, "no peer matches the expected PID, so accept must time out with null");
            assertTrue(server.rejected() >= 1,
                    "the impostor must have been rejected AND the listener kept accepting until the deadline (rejected=" + server.rejected() + ")");
        } finally {
            kill(impostor);
            server.close();
        }
    }

    @Test
    @Timeout(60)
    void serverThatCannotProveTheSecretIsRefusedByTheHelper() throws Exception {
        assumeTrue(HelperPipe.available(), "named pipe not bound (non-Windows?)");
        // EL NOMBRE DE LA TUBERIA ES ENUMERABLE POR CUALQUIER PROCESO: SOLO EL SECRETO SEPARA AL PADRE DE UN IMPOSTOR
        HelperPipe.Server server = HelperPipe.create();
        assertNotNull(server);
        Process child = null;
        try {
            child = spawnHelper(server);
            HelperPipe.Peer peer = server.accept(child.pid(), 20_000);
            assertNotNull(peer, "the helper still connects; the refusal happens at the handshake");
            try {
                // SE CONTESTA EL RETO CON UN SECRETO DISTINTO, QUE ES LO QUE TENDRIA UN SERVIDOR SUPLANTADOR
                String wrong = "0".repeat(Helper.HEX_LEN);
                assertNotEquals(wrong, server.token());
                assertTrue(HelperProtocol.answerChallenge(peer, wrong), "the frame is well formed, only the proof is wrong");
                HelperProtocol.writeRequest(peer, Op.PING, null);
                assertNull(HelperProtocol.readResponse(peer),
                        "the helper must hang up instead of serving an operation to an unproven server");
            } finally {
                peer.close();
            }
            assertTrue(child.waitFor(20, TimeUnit.SECONDS), "the helper must terminate itself");
            assertEquals(5, child.exitValue(), "the helper exits UNAUTHORIZED");
        } finally {
            kill(child);
            server.close();
        }
    }
}
