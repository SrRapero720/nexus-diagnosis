package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.config.Timing;
import mx.nexus.diagnosis.backend.HelperProtocol.Op;
import mx.nexus.diagnosis.backend.HelperProtocol.Request;
import mx.nexus.diagnosis.backend.HelperProtocol.Status;
import mx.nexus.diagnosis.nativebridge.DhcpRaw;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.Wfp;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Inet4Address;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.Timing.*;

// RUNTIME DEL HELPER ELEVADO: VALIDA --HELPER, --TOKEN Y --PARENT, Y SE CONECTA A LA TUBERIA DEL PADRE.
// EXIGE EL PID ESPERADO, AUTENTICA EL SECRETO Y SIRVE SOLO OPCODES VALIDOS.
public final class Helper {
    private static final Marker IT = MarkerManager.getMarker(Helper.class.getSimpleName());

    // ID Y TOKEN SON DE 128 BITS EN HEX: EXACTAMENTE 32 CARACTERES [0-9a-f]
    public static final int HEX_LEN = 32;
    private static final long CONNECT_WINDOW_MS = 10_000, IDLE_CAP_MS = 180_000;
    // CODIGOS DE SALIDA DEL PROCESO HELPER
    private static final int EXIT_OK = 0, EXIT_NO_CONNECT = 3, EXIT_LIFETIME = 4, EXIT_UNAUTHORIZED = 5;

    private Helper() {}

    // INTERRUPTORES VALIDADOS DEL HELPER: ENDPOINT, SECRETO COMPARTIDO Y PID DEL PADRE QUE LO LANZO.
    public record Switches(String id, String token, long parentPid) {}

    // INDICA SI HAY UN INTERRUPTOR DE HELPER EN LOS ARGUMENTOS (PRESENTE PERO INVALIDO ES DISTINTO DE AUSENTE).
    public static boolean hasHelperSwitch(String[] args) {
        for (String a: args) {
            if (a.startsWith("--helper=") || a.startsWith("--token=") || a.startsWith("--parent=")) return true;
        }
        return false;
    }

    // VALIDA UN ID/TOKEN: EXACTAMENTE #HEX_LEN CARACTERES HEXADECIMALES. RECHAZA RUTAS, TEXTO Y LONGITUDES RARAS.
    public static boolean validHex(String s) {
        if (s == null || s.length() != HEX_LEN) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) return false;
        }
        return true;
    }

    // EXTRAE Y VALIDA LOS TRES INTERRUPTORES. ES LA FRONTERA DE ENTRADA DE UN PROCESO A PUNTO
    // DE TENER DERECHOS DE ADMINISTRADOR: SIN RUTAS, SIN TEXTO LIBRE, SIN SORPRESAS DE LONGITUD.
    public static Switches switches(String[] args) {
        String id = null, token = null, parent = null;
        for (String a: args) {
            if (a.startsWith("--helper=")) id = a.substring("--helper=".length());
            else if (a.startsWith("--token=")) token = a.substring("--token=".length());
            else if (a.startsWith("--parent=")) parent = a.substring("--parent=".length());
        }
        if (!validHex(id) || !validHex(token) || parent == null) return null;
        long pid;
        try {
            pid = Long.parseLong(parent);
        } catch (NumberFormatException e) {
            return null;
        }
        if (pid <= 0) return null;
        return new Switches(id, token, pid);
    }

    // CORRE EL BUCLE DEL HELPER PARA LOS INTERRUPTORES YA VALIDADOS; DEVUELVE EL CODIGO DE SALIDA DEL PROCESO.
    public static int run(Switches sw) {
        if (!HelperPipe.available()) {
            LOGGER.warn(IT, "helper transport unavailable");
            return EXIT_NO_CONNECT;
        }
        HelperPipe.Peer peer = HelperPipe.connect(sw.id(), sw.parentPid(), CONNECT_WINDOW_MS);
        if (peer == null) {
            LOGGER.warn(IT, "helper could not connect to (or verify) the parent within {} ms", CONNECT_WINDOW_MS);
            return EXIT_NO_CONNECT;
        }
        SessionActivity activity = new SessionActivity();
        // LOS LATIDOS MANTIENEN VIVA LA SESION; UN PADRE AUSENTE O INACTIVO NO RETIENE PRIVILEGIOS.
        Thread life = ThreadTool.daemon("nexus-helper-life").newThread(() -> {
            try {
                while (ProcessHandle.of(sw.parentPid()).map(ProcessHandle::isAlive).orElse(false)
                        && !activity.expired(System.nanoTime())) Thread.sleep(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            LOGGER.warn(IT, "helper parent exited or session became idle, terminating");
            System.exit(EXIT_LIFETIME);
        });
        life.start();
        try {
            // SALUDO ANTES DE CUALQUIER OPERACION: EL PADRE PRUEBA EL SECRETO O NO SE SIRVE NADA
            if (!HelperProtocol.proveServer(peer, sw.token())) {
                LOGGER.warn(IT, "pipe server failed the challenge, refusing to serve");
                return EXIT_UNAUTHORIZED;
            }
            serve(peer, activity);
            return EXIT_OK;
        } catch (IOException e) {
            LOGGER.warn(IT, "helper handshake failed: {}", e.getMessage());
            return EXIT_UNAUTHORIZED;
        } finally {
            life.interrupt();
            peer.close();
        }
    }

    // SIRVE HASTA EOF; ConfigSession ARMA EL WATCHDOG EN EL HELPER Y NUNCA TOCA Peer FUERA DE SU HILO PROPIETARIO
    private static void serve(HelperPipe.Peer peer, SessionActivity activity) {
        ConfigSession configs = new ConfigSession();
        try {
            Request req;
            while ((req = HelperProtocol.readRequest(peer)) != null) {
                activity.lastRequest = System.nanoTime();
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
                    int duration = analysisTime(Json.object(new String(req.payload(), StandardCharsets.UTF_8)), ETW_SAMPLE);
                    if (duration < 0)
                        HelperProtocol.writeResponse(peer, Status.BAD_REQUEST, bytes("invalid ETW duration"));
                    else HelperProtocol.writeResponse(peer, Status.OK, encodeEtw(Etw.sample(duration)));
                } else if (op == Op.ETW_EVENTS) {
                    // SIEMPRE OK: EL PAYLOAD LLEVA started + codigo + HISTOGRAMA CRUDO DE IDS; EL PADRE LO INTERPRETA
                    int duration = analysisTime(Json.object(new String(req.payload(), StandardCharsets.UTF_8)), ETW_EVENTS);
                    if (duration < 0)
                        HelperProtocol.writeResponse(peer, Status.BAD_REQUEST, bytes("invalid ETW duration"));
                    else HelperProtocol.writeResponse(peer, Status.OK, encodeEtwEvents(Etw.events(duration)));
                } else if (op == Op.DHCP_AUDIT) {
                    Map<String, Object> body = Json.object(new String(req.payload(), StandardCharsets.UTF_8));
                    String guid = body == null ? null : Json.str(body, "ifGuid");
                    String ipv4 = body == null ? null : Json.str(body, "ipv4");
                    int window = analysisTime(body, DHCP_WINDOW), retry = analysisTime(body, DHCP_RETRY);
                    if (!NetConfig.validGuid(guid) || !(IpTools.parseIp(ipv4) instanceof Inet4Address)
                            || window < 0 || retry < 0 || retry >= window) {
                        HelperProtocol.writeResponse(peer, Status.BAD_REQUEST, bytes("adaptador DHCP invalido"));
                    } else {
                        HelperProtocol.writeResponse(peer, Status.OK, DhcpProbe.encode(DhcpRaw.audit(guid, ipv4, window, retry)));
                    }
                } else if (op == Op.BRIDGE_AUDIT) {
                    HelperProtocol.writeResponse(peer, Status.OK, BridgeAudit.encode(BridgeAudit.capture()));
                } else if (op == Op.WAN_ROUTE) {
                    HelperProtocol.writeResponse(peer, Status.OK, WanProbe.serve(req.payload()));
                } else if (op == Op.BEGIN_CONFIG) {
                    NetConfig.Target target = NetConfig.decodeTarget(req.payload());
                    if (configs.current() != null) {
                        HelperProtocol.writeResponse(peer, Status.BAD_REQUEST, bytes("ya existe una transaccion"));
                    } else {
                        NetConfig.Begin begin = NetConfig.begin(target);
                        if (begin.transaction() == null || !configs.begin(begin.transaction()))
                            HelperProtocol.writeResponse(peer, Status.BAD_REQUEST, bytes(begin.reason()));
                        else HelperProtocol.writeResponse(peer, Status.OK, bytes(begin.reason()));
                    }
                } else if (op == Op.SET_ADAPTER_SETTINGS) {
                    AdapterDriver.Edit edit = AdapterDriver.decodeEdit(req.payload());
                    if (configs.current() != null || edit == null) {
                        HelperProtocol.writeResponse(peer, Status.BAD_REQUEST,
                                bytes(configs.current() != null ? "hay una transacción IP pendiente" : "ajustes del adaptador inválidos"));
                    } else {
                        AdapterDriver.Result result = AdapterDriver.apply(edit);
                        HelperProtocol.writeResponse(peer, result.applied() ? Status.OK : Status.ERROR, AdapterDriver.encode(result));
                    }
                } else if (op == Op.SET_IPV4 || op == Op.SET_IPV6 || op == Op.SET_DNS
                        || op == Op.SET_NAME || op == Op.ADAPTER_BOUNCE || op == Op.TO_DHCP
                        || op == Op.SET_IPV6_PRIVACY || op == Op.SET_IPV6_GATEWAY) {
                    NetConfig.Served s = NetConfig.handle(configs.current(), op, req.payload());
                    HelperProtocol.writeResponse(peer, s.status(), s.payload());
                } else if (op == Op.COMMIT_CONFIG || op == Op.REVERT_CONFIG) {
                    NetConfig.Target target = NetConfig.decodeTarget(req.payload());
                    NetConfig.ConfigTransaction transaction = configs.current();
                    if (transaction == null || !transaction.target().equals(target)) {
                        HelperProtocol.writeResponse(peer, Status.BAD_REQUEST, bytes("transaccion u objetivo ausente"));
                    } else if (op == Op.COMMIT_CONFIG) {
                        boolean ok = transaction.commit();
                        HelperProtocol.writeResponse(peer, ok ? Status.OK : Status.ERROR, bytes(transaction.reason()));
                        if (ok) configs.clear(transaction);
                    } else {
                        boolean ok = transaction.rollback("reversion solicitada por el padre");
                        HelperProtocol.writeResponse(peer, ok ? Status.OK : Status.ERROR, bytes(transaction.reason()));
                        if (ok) configs.clear(transaction);
                    }
                } else if (op == Op.RESTORE_CONFIG) {
                    if (configs.current() != null) {
                        HelperProtocol.writeResponse(peer, Status.BAD_REQUEST, bytes("hay una transaccion pendiente"));
                    } else {
                        NetConfig.Served restored = NetConfig.restore(NetConfig.decodeTarget(req.payload()));
                        HelperProtocol.writeResponse(peer, restored.status(), restored.payload());
                    }
                } else {
                    // AUTH SOLO VALE EN EL SALUDO; REPETIRLO O CUALQUIER OPCODE DESCONOCIDO: ERROR, NUNCA UNA ACCION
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
        } finally {
            configs.close("fin o fallo de la tuberia");
        }
    }

    static final class SessionActivity {
        volatile long lastRequest = System.nanoTime();

        boolean expired(long now) {
            return now - lastRequest >= IDLE_CAP_MS * 1_000_000L;
        }
    }

    static final class ConfigSession {
        private volatile NetConfig.ConfigTransaction current;
        private volatile boolean closed;
        private final Thread watchdog;

        ConfigSession() {
            watchdog = ThreadTool.daemon("nexus-config-watchdog").newThread(() -> {
                while (!closed) {
                    NetConfig.ConfigTransaction transaction = current;
                    if (transaction != null && transaction.rollbackIfExpired())
                        LOGGER.warn(IT, "configuration watchdog rolled back {}", transaction.target());
                    try {
                        Thread.sleep(100);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            });
            watchdog.start();
        }

        synchronized boolean begin(NetConfig.ConfigTransaction transaction) {
            if (closed || current != null || transaction == null) return false;
            current = transaction;
            return true;
        }

        NetConfig.ConfigTransaction current() {
            return current;
        }

        synchronized void clear(NetConfig.ConfigTransaction transaction) {
            if (current == transaction) current = null;
        }

        synchronized void close(String reason) {
            if (closed) return;
            closed = true;
            NetConfig.ConfigTransaction transaction = current;
            if (transaction != null) transaction.rollback(reason);
            current = null;
            watchdog.interrupt();
        }
    }

    private static byte[] bytes(String value) {
        return (value == null ? "" : value).getBytes(StandardCharsets.UTF_8);
    }

    static int analysisTime(Map<String, Object> body, Timing timing) {
        if (body == null || !(body.get(timing.key()) instanceof Number number)) return -1;
        long value = number.longValue();
        return value < timing.min() || value > timing.max() || number.doubleValue() != value ? -1 : (int) value;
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
        // providerCount ES EL TOTAL REAL (PUEDE SUPERAR A LOS NOMBRES EMITIDOS); nameCount SOLO LOS QUE VIAJAN
        int providerCount = Math.min(Math.max(s.providerTotal(), ps.size()), 0xFFFF);
        writeShort(out, providerCount);
        int nameCount = Math.min(ps.size(), Wfp.MAX_PROVIDER_NAMES);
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

    // PAYLOAD DE ETW_EVENTS (BE, VARIABLE): started(1) code(4) elapsedMs(4) eventsSeen(4) histCount(1)
    // LUEGO histCount ENTRADAS { id(2) count(4) }, LUEGO mapped(1) Y, SI mapped, retrans(4) rstIn(4) rstOut(4) connFail(4)
    static byte[] encodeEtwEvents(Etw.Events e) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);
        out.write(e.started() ? 1 : 0);
        writeInt(out, e.code());
        writeInt(out, e.elapsedMs());
        writeInt(out, clampU32(e.eventsSeen()));
        List<Etw.IdCount> hist = e.histogram();
        // TOPE DURO: EL histCount CABE EN 1 BYTE Y EL PAYLOAD ENTERO EN LA COTA DE RESPUESTA
        int count = Math.min(hist.size(), Etw.MAX_HISTOGRAM_IDS);
        out.write(count);
        for (int i = 0; i < count; i++) {
            Etw.IdCount ic = hist.get(i);
            writeShort(out, ic.id() & 0xFFFF);
            writeInt(out, clampU32(ic.count()));
        }
        out.write(e.mapped() ? 1 : 0);
        if (e.mapped()) {
            writeInt(out, clampU32(e.retrans()));
            writeInt(out, clampU32(e.rstIn()));
            writeInt(out, clampU32(e.rstOut()));
            writeInt(out, clampU32(e.connFail()));
        }
        return out.toByteArray();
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
