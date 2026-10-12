package mx.nexus.diagnosis.helper;

import mx.nexus.diagnosis.helper.HelperProtocol.Op;
import mx.nexus.diagnosis.helper.HelperProtocol.Response;
import mx.nexus.diagnosis.helper.HelperProtocol.Status;
import mx.nexus.diagnosis.NexusBootstrap;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// PRUEBA DOS PROCESOS SIN ELEVAR: AUTENTICA EL PID LEGÍTIMO Y RECHAZA IMPOSTORES HASTA VENCER EL PLAZO.
// EL ENLACE ENTRE PROCESOS CON DISTINTA ELEVACIÓN REQUIERE UAC Y SE COMPRUEBA MANUALMENTE.
class HelperPipeTest {

    // LANZA EL MISMO BINARIO EN MODO HELPER CON EL JUEGO COMPLETO DE INTERRUPTORES; SIN ELEVACION, SIN UAC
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
                // OPERACION REAL DEL CONJUNTO CERRADO SIN EFECTOS: CONFIRMAR SIN TRANSACCION ABIERTA SE RECHAZA
                HelperProtocol.writeRequest(peer, Op.COMMIT_CONFIG, null);
                Response commit = HelperProtocol.readResponse(peer);
                assertNotNull(commit, "helper must answer a configuration request");
                assertEquals(Status.BAD_REQUEST, commit.status(), "committing without a transaction is rejected");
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
                HelperProtocol.writeRequest(peer, Op.COMMIT_CONFIG, null);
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
