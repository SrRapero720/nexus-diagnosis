package com.nexus.diagnosis.net;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import com.nexus.diagnosis.net.HelperProtocol.Op;
import com.nexus.diagnosis.net.HelperProtocol.Request;
import com.nexus.diagnosis.net.HelperProtocol.Status;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Runtime del helper elevado (el mismo binario relanzado con {@code --helper=<id>}): valida el interruptor como
 * hex de longitud fija, se conecta de vuelta a la tuberia del padre dentro de una ventana acotada, sirve el
 * conjunto CERRADO de operaciones de solo lectura y se autotermina (EOF, violacion de protocolo o el tope
 * absoluto de vida de ~3 min). No acepta ninguna cadena que dirija lo que ejecuta: solo opcodes.
 */
public final class Helper {
    private static final Marker IT = MarkerManager.getMarker(Helper.class.getSimpleName());

    // ID Y TOKEN SON DE 128 BITS EN HEX: EXACTAMENTE 32 CARACTERES [0-9a-f]
    public static final int HEX_LEN = 32;
    private static final long CONNECT_WINDOW_MS = 10_000, LIFETIME_CAP_MS = 180_000;
    // CODIGOS DE SALIDA DEL PROCESO HELPER
    private static final int EXIT_OK = 0, EXIT_BAD_ARGS = 2, EXIT_NO_CONNECT = 3, EXIT_LIFETIME = 4;

    private Helper() {}

    /** Indica si hay un interruptor de helper en los argumentos (presente pero invalido es distinto de ausente). */
    public static boolean hasHelperSwitch(String[] args) {
        for (String a: args) if (a.startsWith("--helper=") || a.startsWith("--token=")) return true;
        return false;
    }

    /** Valida un id/token: exactamente {@link #HEX_LEN} caracteres hexadecimales. Rechaza rutas, texto y longitudes raras. */
    public static boolean validHex(String s) {
        if (s == null || s.length() != HEX_LEN) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) return false;
        }
        return true;
    }

    /**
     * Extrae y valida el id del helper de los argumentos. Devuelve el id si {@code --helper=<hex32>} es valido y
     * cualquier {@code --token=<hex32>} presente tambien lo es; devuelve null si el interruptor esta ausente o
     * malformado (el llamador entonces arranca la GUI o sale). Es la frontera de entrada de un proceso a punto de
     * tener derechos de administrador: sin rutas, sin texto libre, sin sorpresas de longitud.
     */
    public static String helperId(String[] args) {
        String id = null, token = null;
        boolean tokenSeen = false;
        for (String a: args) {
            if (a.startsWith("--helper=")) id = a.substring("--helper=".length());
            else if (a.startsWith("--token=")) {
                token = a.substring("--token=".length());
                tokenSeen = true;
            }
        }
        if (id == null || !validHex(id)) return null;
        if (tokenSeen && !validHex(token)) return null;   // TOKEN PRESENTE PERO MALFORMADO: RECHAZO ESTRICTO
        return id;
    }

    /** Corre el bucle del helper para el id ya validado; devuelve el codigo de salida del proceso. */
    public static int run(String id) {
        if (!HelperPipe.available()) {
            LOGGER.warn(IT, "helper transport unavailable");
            return EXIT_NO_CONNECT;
        }
        HelperPipe.Peer peer = HelperPipe.connect(id, CONNECT_WINDOW_MS);
        if (peer == null) {
            LOGGER.warn(IT, "helper could not connect to parent within {} ms", CONNECT_WINDOW_MS);
            return EXIT_NO_CONNECT;
        }
        // TOPE ABSOLUTO DE VIDA: SI EL PADRE CUELGA LA SESION, EL PROCESO SE AUTOTERMINA
        Thread life = ThreadTool.daemon("nexus-helper-life").newThread(() -> {
            try {
                Thread.sleep(LIFETIME_CAP_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            LOGGER.warn(IT, "helper lifetime cap reached, terminating");
            System.exit(EXIT_LIFETIME);
        });
        life.start();
        try {
            serve(peer);
            return EXIT_OK;
        } finally {
            peer.close();
        }
    }

    // SIRVE PETICIONES HASTA EOF (FIN DE SESION) O UNA VIOLACION DE PROTOCOLO; CADA OPCODE MAPEA A UNA LECTURA CERRADA
    private static void serve(HelperPipe.Peer peer) {
        try {
            Request req;
            while ((req = HelperProtocol.readRequest(peer)) != null) {
                Op op = req.op();
                if (op == Op.PING) {
                    HelperProtocol.writeResponse(peer, Status.OK, null);
                } else if (op == Op.WFP_ENGINE_PROBE) {
                    Wfp.EngineProbe p = Wfp.probeEngine();
                    Status st = p.opened() ? Status.OK : Status.REQUIRES_ELEVATION;
                    HelperProtocol.writeResponse(peer, st, encodeProbe(p));
                } else if (op == Op.WFP_FILTER_SUMMARY) {
                    Wfp.FilterSummary fs = Wfp.filterSummary();
                    Status st = fs.opened() ? Status.OK : Status.REQUIRES_ELEVATION;
                    HelperProtocol.writeResponse(peer, st, encodeFilters(fs));
                } else if (op == Op.ETW_SAMPLE) {
                    // SIEMPRE OK: EL PAYLOAD LLEVA EL VEREDICTO HONESTO (started + codigo); EL PADRE LO INTERPRETA
                    HelperProtocol.writeResponse(peer, Status.OK, encodeEtw(Etw.sample()));
                } else {
                    // AUTH (INESPERADO EN LA RUTA DE TUBERIA) O CUALQUIER OPCODE DESCONOCIDO: ERROR, NUNCA UNA ACCION
                    Status st = op == Op.AUTH ? Status.BAD_REQUEST : Status.UNKNOWN_OP;
                    LOGGER.debug(IT, "unexpected opcode {} (raw {})", op, req.opCode());
                    HelperProtocol.writeResponse(peer, st, null);
                }
            }
            LOGGER.info(IT, "helper session ended (EOF)");
        } catch (HelperProtocol.ProtocolException e) {
            LOGGER.warn(IT, "protocol violation, terminating session: {}", e.getMessage());
        } catch (IOException e) {
            LOGGER.info(IT, "helper channel closed: {}", e.getMessage());
        }
    }

    // PAYLOAD DE WFP_ENGINE_PROBE: opened(1) + code(4, BE). EL PADRE SIEMPRE RECIBE EL CODIGO WIN32 EXACTO
    static byte[] encodeProbe(Wfp.EngineProbe p) {
        int c = p.code();
        return new byte[]{(byte) (p.opened() ? 1 : 0),
                (byte) (c >>> 24), (byte) (c >>> 16), (byte) (c >>> 8), (byte) c};
    }

    // PAYLOAD DE WFP_FILTER_SUMMARY (BE, FIJO + LISTA ACOTADA): opened(1) code(4) total(4) blocking(4) capped(1)
    // providerCount(2) nameCount(1), LUEGO nameCount ENTRADAS { blockCount(2) nameLen(1) name(UTF-8) }
    static byte[] encodeFilters(Wfp.FilterSummary s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);
        out.write(s.opened() ? 1 : 0);
        writeInt(out, s.code());
        writeInt(out, Math.max(0, s.total()));
        writeInt(out, Math.max(0, s.blocking()));
        out.write(s.capped() ? 1 : 0);
        List<Wfp.ProviderBlock> ps = s.providers();
        int providerCount = Math.min(ps.size(), 0xFFFF);
        writeShort(out, providerCount);
        int nameCount = Math.min(providerCount, Wfp.MAX_PROVIDER_NAMES);
        out.write(nameCount);
        for (int i = 0; i < nameCount; i++) {
            Wfp.ProviderBlock pb = ps.get(i);
            writeShort(out, Math.min(Math.max(0, pb.blocking()), 0xFFFF));
            byte[] nb = pb.name() == null ? new byte[0] : pb.name().getBytes(StandardCharsets.UTF_8);
            if (nb.length > Wfp.MAX_PROVIDER_NAME_BYTES) {
                // RECORTA SIN PARTIR UNA SECUENCIA UTF-8 MULTIBYTE
                int end = Wfp.MAX_PROVIDER_NAME_BYTES;
                while (end > 0 && (nb[end] & 0xC0) == 0x80) end--;
                nb = Arrays.copyOf(nb, end);
            }
            out.write(nb.length);
            out.write(nb, 0, nb.length);
        }
        return out.toByteArray();
    }

    // PAYLOAD DE ETW_SAMPLE (BE, FIJO 26): started(1) providerEnabled(1) code(4) elapsedMs(4)
    // numberOfBuffers(4) buffersWritten(4) eventsLost(4) realtimeLost(4)
    static byte[] encodeEtw(Etw.Sample s) {
        byte[] b = new byte[26];
        b[0] = (byte) (s.started() ? 1 : 0);
        b[1] = (byte) (s.providerEnabled() ? 1 : 0);
        putInt(b, 2, s.code());
        putInt(b, 6, s.elapsedMs());
        putInt(b, 10, clampU32(s.numberOfBuffers()));
        putInt(b, 14, clampU32(s.buffersWritten()));
        putInt(b, 18, clampU32(s.eventsLost()));
        putInt(b, 22, clampU32(s.realtimeLost()));
        return b;
    }

    private static void writeInt(ByteArrayOutputStream out, int v) {
        out.write((v >>> 24) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static void writeShort(ByteArrayOutputStream out, int v) {
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static void putInt(byte[] b, int off, int v) {
        b[off] = (byte) (v >>> 24);
        b[off + 1] = (byte) (v >>> 16);
        b[off + 2] = (byte) (v >>> 8);
        b[off + 3] = (byte) v;
    }

    private static int clampU32(long v) {
        if (v <= 0) return 0;
        return v >= 0xFFFFFFFFL ? 0xFFFFFFFF : (int) v;
    }
}
