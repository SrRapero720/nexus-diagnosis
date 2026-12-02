package mx.nexus.diagnosis.helper;

import mx.nexus.diagnosis.helper.HelperProtocol.Op;
import mx.nexus.diagnosis.helper.HelperProtocol.Request;
import mx.nexus.diagnosis.helper.HelperProtocol.Status;
import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.nativebridge.AdapterDriver;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Runtime del helper elevado: valida --helper, --token y --parent y se conecta a la tubería del padre.
 * Exige el pid esperado, autentica el secreto y sirve solo opcodes válidos.
 */
public final class Helper {
    private static final Marker IT = MarkerManager.getMarker(Helper.class.getSimpleName());

    /** Longitud en caracteres hex del id y del token (128 bits). */
    public static final int HEX_LEN = 32;
    private static final long CONNECT_WINDOW_MS = 10_000, IDLE_CAP_MS = 180_000;
    // CODIGOS DE SALIDA DEL PROCESO HELPER
    private static final int EXIT_OK = 0, EXIT_NO_CONNECT = 3, EXIT_LIFETIME = 4, EXIT_UNAUTHORIZED = 5;

    private Helper() {}

    /** Interruptores validados del helper: endpoint, secreto compartido y pid del padre que lo lanzó. */
    public record Switches(String id, String token, long parentPid) {}

    /** Indica si los argumentos traen algún interruptor de helper, aunque sea inválido. */
    public static boolean hasHelperSwitch(String[] args) {
        for (String a: args) {
            if (a.startsWith("--helper=") || a.startsWith("--token=") || a.startsWith("--parent=")) return true;
        }
        return false;
    }

    /** Indica si el texto tiene exactamente {@link #HEX_LEN} caracteres hexadecimales. */
    public static boolean validHex(String s) {
        if (s == null || s.length() != HEX_LEN) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) return false;
        }
        return true;
    }

    /** Extrae y valida los tres interruptores, o devuelve null si alguno falta o es inválido. */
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

    /** Corre el bucle del helper con los interruptores validados y devuelve el código de salida del proceso. */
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
        Thread life = Threads.start("nexus-helper-life", () -> {
            try {
                // UNA TRANSACCION DEL CONTROLADOR EN CURSO TERMINA (O SE REVIERTE) AUNQUE LA GUI SE HAYA CERRADO
                while (activity.busy || ProcessHandle.of(sw.parentPid()).map(ProcessHandle::isAlive).orElse(false)
                        && !activity.expired(System.nanoTime())) Thread.sleep(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            LOGGER.warn(IT, "helper parent exited or session became idle, terminating");
            System.exit(EXIT_LIFETIME);
        });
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
                if (op == Op.BEGIN_CONFIG) {
                    Adapter.Target target = NetConfig.decodeTarget(req.payload());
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
                        activity.busy = true;
                        AdapterDriver.Result result;
                        try {
                            result = AdapterDriver.apply(edit);
                        } finally {
                            activity.busy = false;
                            activity.lastRequest = System.nanoTime();
                        }
                        HelperProtocol.writeResponse(peer, result.applied() ? Status.OK : Status.ERROR, AdapterDriver.encode(result));
                    }
                } else if (op == Op.SET_IPV4 || op == Op.SET_IPV6 || op == Op.SET_DNS
                        || op == Op.SET_NAME || op == Op.ADAPTER_BOUNCE || op == Op.TO_DHCP
                        || op == Op.SET_IPV6_PRIVACY || op == Op.SET_IPV6_GATEWAY) {
                    NetConfig.Served s = NetConfig.handle(configs.current(), op, req.payload());
                    HelperProtocol.writeResponse(peer, s.status(), s.payload());
                } else if (op == Op.COMMIT_CONFIG || op == Op.REVERT_CONFIG) {
                    Adapter.Target target = NetConfig.decodeTarget(req.payload());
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

    /** Marca de actividad de la sesión para expirar el helper por inactividad. */
    public static final class SessionActivity {
        public volatile long lastRequest = System.nanoTime();
        public volatile boolean busy;

        /** Indica si pasó el tiempo máximo de inactividad desde la última petición. */
        public boolean expired(long now) {
            return now - lastRequest >= IDLE_CAP_MS * 1_000_000L;
        }
    }

    /** Sesión de configuración que conserva una transacción activa y la revierte si expira. */
    public static final class ConfigSession {
        private volatile NetConfig.ConfigTransaction current;
        private volatile boolean closed;
        private final Thread watchdog;

        /** Crea la sesión y arranca su vigilante de reversión. */
        public ConfigSession() {
            watchdog = Threads.start("nexus-config-watchdog", () -> {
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
        }

        /** Inicia la transacción, o devuelve false si la sesión está cerrada u ocupada o la transacción es nula. */
        public synchronized boolean begin(NetConfig.ConfigTransaction transaction) {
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

        /** Cierra la sesión, revierte la transacción activa y detiene el vigilante. */
        public synchronized void close(String reason) {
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
}
