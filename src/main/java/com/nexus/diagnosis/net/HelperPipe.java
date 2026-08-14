package com.nexus.diagnosis.net;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicBoolean;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/**
 * Canal IPC parent-helper sobre una tuberia con nombre local (kernel32), enlazado por FFM como el resto del
 * proyecto. El padre CREA la tuberia {@code \\.\pipe\nexus-<random128>} antes de lanzar nada, con una DACL
 * restringida al SID del usuario actual y {@code FILE_FLAG_FIRST_PIPE_INSTANCE}; el helper la abre con
 * {@code CreateFileW}. Que sostiene el diseno: la DACL excluye a OTROS usuarios y el acceso remoto (el malware
 * del MISMO usuario comparte el SID, asi que quien lo frena es el chequeo de PID por
 * {@code GetNamedPipeClientProcessId}); el nombre aleatorio impide reclamar el nombre antes que el padre; y
 * como el espacio de nombres de tuberias es ENUMERABLE por cualquier proceso, ese nombre NO autentica a nadie:
 * el helper valida al servidor por {@code GetNamedPipeServerProcessId} y por el reto HMAC sobre el secreto que
 * solo viaja en su linea de comandos.
 */
@SuppressWarnings("restricted")
public final class HelperPipe {
    private static final Marker IT = MarkerManager.getMarker(HelperPipe.class.getSimpleName());

    // OPEN_MODE = PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE; PIPE_MODE = BYTE|BYTE|WAIT|REJECT_REMOTE_CLIENTS
    private static final int PIPE_ACCESS_DUPLEX = 0x00000003, FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
    private static final int OPEN_MODE = PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE;
    private static final int PIPE_REJECT_REMOTE_CLIENTS = 0x00000008;   // BYTE/READMODE_BYTE/WAIT SON 0
    private static final int PIPE_MODE = PIPE_REJECT_REMOTE_CLIENTS;
    private static final int MAX_INSTANCES = 1, BUFSZ = 4096, DEFAULT_TIMEOUT_MS = 5000;

    private static final int GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000, OPEN_EXISTING = 3;
    private static final int SDDL_REVISION_1 = 1, TOKEN_QUERY = 0x0008, TOKEN_USER = 1;
    private static final long INVALID_HANDLE = -1L;
    // ERRORES WIN32 RELEVANTES DE LA TUBERIA
    private static final int ERROR_FILE_NOT_FOUND = 2, ERROR_BROKEN_PIPE = 109, ERROR_PIPE_BUSY = 231,
            ERROR_NO_DATA = 232, ERROR_PIPE_NOT_CONNECTED = 233, ERROR_PIPE_CONNECTED = 535;

    // SECURITY_ATTRIBUTES x64 (24): nLength@0, lpSecurityDescriptor@8, bInheritHandle@16
    private static final StructLayout SA_LAYOUT = MemoryLayout.structLayout(
            JAVA_INT.withName("nLength"), MemoryLayout.paddingLayout(4),
            ADDRESS.withName("lpSecurityDescriptor"),
            JAVA_INT.withName("bInheritHandle"), MemoryLayout.paddingLayout(4));
    public static final long SA_SIZE = SA_LAYOUT.byteSize();
    private static final long SA_OFF_LEN = 0, SA_OFF_SD = 8, SA_OFF_INHERIT = 16;

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor CREATE_PIPE = FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS);
        // ConnectNamedPipe (CON CAPTURA), GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, ConvertSidToStringSidW
        public static final FunctionDescriptor CONNECT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        // DisconnectNamedPipe, FlushFileBuffers, CloseHandle
        public static final FunctionDescriptor INT_PTR = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor CREATE_FILE = FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor WAIT_PIPE = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT);
        // ReadFile, WriteFile (CON CAPTURA)
        public static final FunctionDescriptor IO_FILE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor LOCAL_FREE = FunctionDescriptor.of(ADDRESS, ADDRESS);
        public static final FunctionDescriptor CUR_PROC = FunctionDescriptor.of(ADDRESS);
        public static final FunctionDescriptor OPEN_TOKEN = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor TOKEN_INFO = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor STR_TO_SD = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final StructLayout CAP_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = CAP_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));

    private static final MethodHandle CREATE_PIPE, CONNECT, DISCONNECT, CREATE_FILE, WAIT_PIPE, CLIENT_PID,
            SERVER_PID, READ_FILE, WRITE_FILE, FLUSH, CLOSE_HANDLE, LOCAL_FREE, CUR_PROC,
            OPEN_TOKEN, GET_TOKEN_INFO, SID_TO_STR, STR_TO_SD;

    static {
        MethodHandle createPipe = null, connect = null, disconnect = null, createFile = null, waitPipe = null,
                clientPid = null, serverPid = null, readFile = null, writeFile = null, flush = null, closeH = null,
                localFree = null, curProc = null, openTok = null, getTok = null, sidToStr = null, strToSd = null;
        try {
            SymbolLookup k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            createPipe = LINKER.downcallHandle(k32.findOrThrow("CreateNamedPipeW"), Desc.CREATE_PIPE, Desc.CAPTURE);
            connect = LINKER.downcallHandle(k32.findOrThrow("ConnectNamedPipe"), Desc.CONNECT, Desc.CAPTURE);
            disconnect = LINKER.downcallHandle(k32.findOrThrow("DisconnectNamedPipe"), Desc.INT_PTR);
            createFile = LINKER.downcallHandle(k32.findOrThrow("CreateFileW"), Desc.CREATE_FILE, Desc.CAPTURE);
            waitPipe = LINKER.downcallHandle(k32.findOrThrow("WaitNamedPipeW"), Desc.WAIT_PIPE);
            clientPid = LINKER.downcallHandle(k32.findOrThrow("GetNamedPipeClientProcessId"), Desc.CONNECT);
            serverPid = LINKER.downcallHandle(k32.findOrThrow("GetNamedPipeServerProcessId"), Desc.CONNECT);
            readFile = LINKER.downcallHandle(k32.findOrThrow("ReadFile"), Desc.IO_FILE, Desc.CAPTURE);
            writeFile = LINKER.downcallHandle(k32.findOrThrow("WriteFile"), Desc.IO_FILE, Desc.CAPTURE);
            flush = LINKER.downcallHandle(k32.findOrThrow("FlushFileBuffers"), Desc.INT_PTR);
            closeH = LINKER.downcallHandle(k32.findOrThrow("CloseHandle"), Desc.INT_PTR);
            localFree = LINKER.downcallHandle(k32.findOrThrow("LocalFree"), Desc.LOCAL_FREE);
            curProc = LINKER.downcallHandle(k32.findOrThrow("GetCurrentProcess"), Desc.CUR_PROC);
            openTok = LINKER.downcallHandle(adv.findOrThrow("OpenProcessToken"), Desc.OPEN_TOKEN);
            getTok = LINKER.downcallHandle(adv.findOrThrow("GetTokenInformation"), Desc.TOKEN_INFO);
            sidToStr = LINKER.downcallHandle(adv.findOrThrow("ConvertSidToStringSidW"), Desc.CONNECT);
            strToSd = LINKER.downcallHandle(adv.findOrThrow("ConvertStringSecurityDescriptorToSecurityDescriptorW"), Desc.STR_TO_SD);
            LOGGER.info(IT, "Native pipe bound (kernel32 named pipe + advapi32 SID/SD)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native pipe unavailable: {}", t.toString());
        }
        CREATE_PIPE = createPipe;
        CONNECT = connect;
        DISCONNECT = disconnect;
        CREATE_FILE = createFile;
        WAIT_PIPE = waitPipe;
        CLIENT_PID = clientPid;
        SERVER_PID = serverPid;
        READ_FILE = readFile;
        WRITE_FILE = writeFile;
        FLUSH = flush;
        CLOSE_HANDLE = closeH;
        LOCAL_FREE = localFree;
        CUR_PROC = curProc;
        OPEN_TOKEN = openTok;
        GET_TOKEN_INFO = getTok;
        SID_TO_STR = sidToStr;
        STR_TO_SD = strToSd;
    }

    private HelperPipe() {}

    /** Indica si el binding contra kernel32/advapi32 quedo enlazado. */
    public static boolean available() {
        return CREATE_PIPE != null && CONNECT != null && CLIENT_PID != null && SERVER_PID != null && READ_FILE != null;
    }

    /** Nombre canonico de la tuberia para un id de 32 hex; padre y helper lo derivan igual. */
    public static String pipeName(String id) {
        return "\\\\.\\pipe\\nexus-" + id;
    }

    /**
     * Servidor de la tuberia en el lado del padre. Se enlaza ANTES de elevar; si {@link #create()} devuelve null
     * el padre aborta sin elevar. El bucle de aceptacion valida el PID del par y rechaza a los impostores sin
     * dejar de escuchar hasta que llega el par verificado o vence el plazo. Contrato de hilos: crear, aceptar y
     * cerrar el servidor (y usar el {@link Peer} devuelto) en el MISMO hilo; las arenas son confinadas porque la
     * imagen nativa no soporta cerrar arenas compartidas.
     */
    public static final class Server implements AutoCloseable {
        // CONFINADA AL HILO DEL PADRE: create/accept/close CORREN EN EL MISMO HILO. NUNCA COMPARTIDA:
        // CERRAR UNA Arena.ofShared EN LA IMAGEN NATIVA LANZA UnsupportedFeatureError (SharedArenaSupport OFF)
        private final Arena arena;
        private final MemorySegment handle;
        private final MemorySegment nameSeg;
        private final String id;
        private final String token;
        private volatile boolean stop;
        private volatile long rejected;

        private Server(Arena arena, MemorySegment handle, MemorySegment nameSeg, String id, String token) {
            this.arena = arena;
            this.handle = handle;
            this.nameSeg = nameSeg;
            this.id = id;
            this.token = token;
        }

        /** El id de 32 hex que viaja en la linea de comandos del helper (no la ruta completa). */
        public String id() {
            return id;
        }

        /** Secreto compartido de 32 hex: prueba la identidad del padre ante el helper. Nunca se registra ni se muestra. */
        public String token() {
            return token;
        }

        /** Numero de conexiones rechazadas por PID no coincidente; para observar el bucle en pruebas. */
        public long rejected() {
            return rejected;
        }

        /**
         * Espera al par cuyo PID sea {@code expectedPid} hasta {@code deadlineMs}. Un PID que no coincide se cierra
         * y el bucle sigue escuchando (nunca muere en la primera conexion mala). Devuelve el par verificado, o null
         * si vence el plazo. Un handle abierto del proceso lanzado fija el PID contra reuso (cierra el TOCTOU).
         */
        public Peer accept(long expectedPid, long deadlineMs) {
            long end = System.nanoTime() + deadlineMs * 1_000_000L;
            // BANDERA PURA (SET/GET): EL PLAZO PUEDE VENCER Y DEJAR LA LECTURA SIN HAPPENS-BEFORE CON EL HILO DEL BUCLE
            AtomicBoolean verified = new AtomicBoolean();
            Thread loop = ThreadTool.daemon("nexus-helper-accept").newThread(() -> {
                // CAPTURA DE GetLastError EN UNA ARENA PROPIA DEL BUCLE: NACE Y MUERE EN ESTE HILO (CONFINADA)
                try (Arena la = Arena.ofConfined()) {
                    MemorySegment cap = la.allocate(CAP_LAYOUT);
                    while (!stop) {
                        if (!connectOne(cap)) break;   // ERROR (O TEARDOWN): TUBERIA INUTILIZABLE
                        if (stop) break;
                        long pid = pidOf(CLIENT_PID, handle);
                        if (pid != 0 && pid == expectedPid) {
                            verified.set(true);
                            return;
                        }
                        rejected++;
                        invoke0(DISCONNECT, handle);   // LIBERA LA UNICA INSTANCIA PARA LA SIGUIENTE CONEXION
                    }
                } catch (Throwable t) {
                    LOGGER.warn(IT, "accept loop failed", t);
                }
            });
            loop.start();
            try {
                loop.join(Math.max(1L, (end - System.nanoTime()) / 1_000_000L));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            // EL PEER SE CONSTRUYE EN EL HILO LLAMADOR: SU ARENA QUEDA CONFINADA AL HILO QUE LO USA Y LO CIERRA
            if (verified.get()) return new Peer(handle, false);
            // VENCIO EL PLAZO: DETENER EL BUCLE Y DESBLOQUEAR EL ConnectNamedPipe PENDIENTE CON UNA AUTO-CONEXION
            stop = true;
            unblock();
            // SE ESPERA AL HILO, NO SOLO AL LATCH: CERRAR EL HANDLE CON UN ConnectNamedPipe PENDIENTE ES UNA CARRERA
            try {
                loop.join(2000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return verified.get() ? new Peer(handle, false) : null;
        }

        @Override
        public void close() {
            stop = true;
            invoke0(DISCONNECT, handle);
            invoke0(CLOSE_HANDLE, handle);
            arena.close();
        }

        // ConnectNamedPipe BLOQUEANTE; true SI HAY CLIENTE, false ANTE CUALQUIER ERROR (INCLUIDO EL CIERRE EN TEARDOWN)
        private boolean connectOne(MemorySegment cap) {
            int r;
            try {
                r = (int) CONNECT.invokeExact(cap, handle, MemorySegment.NULL);
            } catch (Throwable t) {
                LOGGER.debug(IT, "ConnectNamedPipe threw", t);
                return false;
            }
            if (r != 0) return true;
            int err = (int) LAST_ERROR.get(cap, 0L);
            // ERROR_PIPE_CONNECTED: EL CLIENTE SE CONECTO ENTRE CreateNamedPipe Y ConnectNamedPipe; CUENTA COMO CONECTADO
            if (err == ERROR_PIPE_CONNECTED) return true;
            if (!stop) LOGGER.debug(IT, "ConnectNamedPipe err={}", err);
            return false;
        }

        // AUTO-CONEXION PARA DESBLOQUEAR EL ConnectNamedPipe PENDIENTE AL VENCER EL PLAZO; EL BUCLE SALE POR stop
        private void unblock() {
            try (Arena ar = Arena.ofConfined()) {
                MemorySegment cap = ar.allocate(CAP_LAYOUT);
                MemorySegment h = (MemorySegment) CREATE_FILE.invokeExact(cap, nameSeg,
                        GENERIC_READ | GENERIC_WRITE, 0, MemorySegment.NULL, OPEN_EXISTING, 0, MemorySegment.NULL);
                if (h.address() != INVALID_HANDLE) invoke0(CLOSE_HANDLE, h);
            } catch (Throwable t) {
                LOGGER.debug(IT, "pipe unblock failed", t);
            }
        }
    }

    /**
     * Extremo conectado del canal: implementa {@link HelperProtocol.Channel} sobre {@code ReadFile}/{@code WriteFile}
     * bloqueantes. El par del servidor no posee el handle (lo cierra el {@link Server}); el par del cliente si.
     * Se construye, se usa y se cierra en el MISMO hilo: su arena es confinada (ver nota en {@link Server}).
     */
    public static final class Peer implements HelperProtocol.Channel, AutoCloseable {
        private final MemorySegment handle;
        private final boolean ownsHandle;
        private final Arena io;   // CONFINADA: EL PAR SE CONSTRUYE EN EL HILO QUE LO USA Y LO CIERRA
        private final MemorySegment cap, buf, count;
        private volatile boolean closed;

        private Peer(MemorySegment handle, boolean ownsHandle) {
            this.handle = handle;
            this.ownsHandle = ownsHandle;
            this.io = Arena.ofConfined();
            this.cap = io.allocate(CAP_LAYOUT);
            this.buf = io.allocate(BUFSZ);
            this.count = io.allocate(JAVA_INT);
        }

        @Override
        public void writeAll(byte[] src, int off, int len) throws IOException {
            int done = 0;
            while (done < len) {
                int chunk = Math.min(len - done, BUFSZ);
                MemorySegment.copy(src, off + done, buf, ValueLayout.JAVA_BYTE, 0L, chunk);
                int r;
                try {
                    r = (int) WRITE_FILE.invokeExact(cap, handle, buf, chunk, count, MemorySegment.NULL);
                } catch (Throwable t) {
                    throw new IOException("WriteFile threw", t);
                }
                if (r == 0) throw new IOException("WriteFile err=" + (int) LAST_ERROR.get(cap, 0L));
                int w = count.get(JAVA_INT, 0);
                if (w <= 0) throw new IOException("WriteFile wrote 0");
                done += w;
            }
        }

        @Override
        public boolean readFully(byte[] dst, int off, int len) throws IOException {
            if (len == 0) return true;
            int got = 0;
            while (got < len) {
                int chunk = Math.min(len - got, BUFSZ);
                int r;
                try {
                    r = (int) READ_FILE.invokeExact(cap, handle, buf, chunk, count, MemorySegment.NULL);
                } catch (Throwable t) {
                    throw new IOException("ReadFile threw", t);
                }
                if (r == 0) {
                    int err = (int) LAST_ERROR.get(cap, 0L);
                    // FIN DEL OTRO EXTREMO: EOF LIMPIO SOLO SI NO HABIAMOS LEIDO NADA; SI NO, TRAMA TRUNCADA
                    if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_NO_DATA) {
                        if (got == 0) return false;
                        throw new HelperProtocol.ProtocolException("truncated read, err=" + err);
                    }
                    throw new IOException("ReadFile err=" + err);
                }
                int n = count.get(JAVA_INT, 0);
                if (n == 0) {
                    if (got == 0) return false;
                    throw new HelperProtocol.ProtocolException("EOF mid-frame");
                }
                MemorySegment.copy(buf, ValueLayout.JAVA_BYTE, 0L, dst, off + got, n);
                got += n;
            }
            return true;
        }

        @Override
        public synchronized void close() {
            if (closed) return;
            closed = true;
            try {
                invoke0(FLUSH, handle);
                if (ownsHandle) {
                    invoke0(CLOSE_HANDLE, handle);
                } else {
                    invoke0(DISCONNECT, handle);
                }
            } finally {
                io.close();
            }
        }
    }

    // ===================== CREACION Y CONEXION =====================

    /**
     * Crea la tuberia con la DACL del usuario actual y FIRST_PIPE_INSTANCE. Devuelve null si el binding falta,
     * si no se puede resolver el SID o construir el descriptor, o si CreateNamedPipeW falla: el padre debe
     * entonces abortar SIN elevar. Ninguna ruta crea una tuberia sin restringir.
     */
    public static Server create() {
        if (!available() || STR_TO_SD == null) return null;
        Arena arena = Arena.ofConfined();
        try (Arena scratch = Arena.ofConfined()) {
            // DOS VALORES DISTINTOS: EL id NOMBRA LA TUBERIA (PUBLICO, ENUMERABLE) Y EL token AUTENTICA AL PADRE
            SecureRandom rng = new SecureRandom();
            byte[] rnd = new byte[16], secret = new byte[16];
            rng.nextBytes(rnd);
            rng.nextBytes(secret);
            String id = hex(rnd), token = hex(secret);
            MemorySegment nameSeg = wide(arena, pipeName(id));

            String sid = currentUserSid(scratch);
            if (sid == null) {
                LOGGER.warn(IT, "cannot resolve current user SID; refusing to create an unrestricted pipe");
                arena.close();
                return null;
            }
            // DACL PROTEGIDA: USUARIO ACTUAL MAS ADMINISTRADORES. BA HACE FALTA PORQUE EN UNA CUENTA ESTANDAR EL UAC
            // ELEVA CON OTRA CUENTA Y EL HELPER TENDRIA OTRO SID; SOLO AÑADE PROCESOS YA ELEVADOS, QUE NO GANAN NADA
            MemorySegment sddl = wide(scratch, "D:P(A;;GA;;;" + sid + ")(A;;GA;;;BA)");
            MemorySegment ppSD = scratch.allocate(ADDRESS);
            int okSd;
            try {
                okSd = (int) STR_TO_SD.invokeExact(sddl, SDDL_REVISION_1, ppSD, MemorySegment.NULL);
            } catch (Throwable t) {
                LOGGER.warn(IT, "ConvertStringSecurityDescriptor threw", t);
                arena.close();
                return null;
            }
            if (okSd == 0) {
                LOGGER.warn(IT, "ConvertStringSecurityDescriptor failed");
                arena.close();
                return null;
            }
            MemorySegment pSD = ppSD.get(ADDRESS, 0);
            MemorySegment sa = scratch.allocate(SA_SIZE);
            sa.set(JAVA_INT, SA_OFF_LEN, (int) SA_SIZE);
            sa.set(ADDRESS, SA_OFF_SD, pSD);
            sa.set(JAVA_INT, SA_OFF_INHERIT, 0);

            MemorySegment cap = scratch.allocate(CAP_LAYOUT);
            MemorySegment handle;
            try {
                handle = (MemorySegment) CREATE_PIPE.invokeExact(cap, nameSeg, OPEN_MODE, PIPE_MODE,
                        MAX_INSTANCES, BUFSZ, BUFSZ, DEFAULT_TIMEOUT_MS, sa);
            } catch (Throwable t) {
                localFree(pSD);   // arena LO CIERRA EL catch EXTERNO; NO CERRAR DOS VECES
                throw new IllegalStateException("CreateNamedPipeW threw", t);
            }
            localFree(pSD);   // LA TUBERIA YA COPIO EL DESCRIPTOR
            if (handle.address() == INVALID_HANDLE) {
                LOGGER.warn(IT, "CreateNamedPipeW failed err={}", (int) LAST_ERROR.get(cap, 0L));
                arena.close();
                return null;
            }
            LOGGER.info(IT, "Helper pipe bound (single instance, user-only DACL)");
            return new Server(arena, handle, nameSeg, id, token);
        } catch (RuntimeException e) {
            arena.close();
            throw e;
        }
    }

    /**
     * Lado del helper: abre la tuberia del padre reintentando dentro de {@code windowMs}. Un {@code ERROR_PIPE_BUSY}
     * se reintenta via WaitNamedPipeW (reintento de CONEXION, nunca de elevacion). Exige que el servidor sea el
     * proceso {@code expectedServerPid}: el nombre de la tuberia es publico, el PID del padre no se puede suplantar.
     * Devuelve el par verificado o null.
     */
    public static Peer connect(String id, long expectedServerPid, long windowMs) {
        if (!available()) return null;
        long end = System.nanoTime() + windowMs * 1_000_000L;
        try (Arena scratch = Arena.ofConfined()) {
            MemorySegment nameSeg = wide(scratch, pipeName(id));
            MemorySegment cap = scratch.allocate(CAP_LAYOUT);
            while (true) {
                MemorySegment h;
                try {
                    h = (MemorySegment) CREATE_FILE.invokeExact(cap, nameSeg,
                            GENERIC_READ | GENERIC_WRITE, 0, MemorySegment.NULL, OPEN_EXISTING, 0, MemorySegment.NULL);
                } catch (Throwable t) {
                    throw new IllegalStateException("CreateFileW threw", t);
                }
                if (h.address() != INVALID_HANDLE) {
                    long owner = pidOf(SERVER_PID, h);
                    if (owner != 0 && owner == expectedServerPid) return new Peer(h, true);
                    LOGGER.warn(IT, "pipe server pid {} does not match the launching parent {}", owner, expectedServerPid);
                    invoke0(CLOSE_HANDLE, h);
                    return null;
                }
                int err = (int) LAST_ERROR.get(cap, 0L);
                long remainMs = (end - System.nanoTime()) / 1_000_000L;
                if (remainMs <= 0) return null;
                if (err == ERROR_PIPE_BUSY) {
                    int wait = (int) Math.min(remainMs, 500L);
                    try {
                        int ignored = (int) WAIT_PIPE.invokeExact(nameSeg, wait);
                    } catch (Throwable t) {
                        LOGGER.debug(IT, "WaitNamedPipeW threw", t);
                    }
                    continue;
                }
                if (err == ERROR_FILE_NOT_FOUND) {
                    // EL PADRE ENLAZA ANTES DE LANZAR, PERO SE TOLERA UNA VENTANA BREVE POR CARRERA
                    sleep(50);
                    continue;
                }
                LOGGER.warn(IT, "CreateFileW to helper pipe failed err={}", err);
                return null;
            }
        }
    }

    // ===================== HELPERS NATIVOS =====================

    // SID DEL USUARIO DEL PROCESO VIA TokenUser (PATRON DE TAMANO EN DOS LLAMADAS) + ConvertSidToStringSidW
    private static String currentUserSid(Arena ar) {
        if (OPEN_TOKEN == null || GET_TOKEN_INFO == null || SID_TO_STR == null) return null;
        try {
            MemorySegment proc = (MemorySegment) CUR_PROC.invokeExact();   // PSEUDO-HANDLE, NO SE CIERRA
            MemorySegment tokenOut = ar.allocate(ADDRESS);
            if ((int) OPEN_TOKEN.invokeExact(proc, TOKEN_QUERY, tokenOut) == 0) return null;
            MemorySegment token = tokenOut.get(ADDRESS, 0);
            try {
                MemorySegment needed = ar.allocate(JAVA_INT);
                int probe = (int) GET_TOKEN_INFO.invokeExact(token, TOKEN_USER, MemorySegment.NULL, 0, needed);
                int size = needed.get(JAVA_INT, 0);
                if (probe != 0 || size <= 0) return null;   // SIN ERROR_INSUFFICIENT_BUFFER O TAMANO ABSURDO
                MemorySegment tu = ar.allocate(size);
                if ((int) GET_TOKEN_INFO.invokeExact(token, TOKEN_USER, tu, size, needed) == 0) return null;
                MemorySegment sidPtr = tu.get(ADDRESS, 0);   // TOKEN_USER.User.Sid @0
                MemorySegment strOut = ar.allocate(ADDRESS);
                if ((int) SID_TO_STR.invokeExact(sidPtr, strOut) == 0) return null;
                MemorySegment strSid = strOut.get(ADDRESS, 0);
                String sid = wstr(strSid);
                localFree(strSid);
                return sid;
            } finally {
                invoke0(CLOSE_HANDLE, token);
            }
        } catch (Throwable t) {
            LOGGER.warn(IT, "currentUserSid failed: {}", t.toString());
            return null;
        }
    }

    // PID DEL EXTREMO PEDIDO (GetNamedPipeClientProcessId / GetNamedPipeServerProcessId), O 0 SI FALLA
    private static long pidOf(MethodHandle mh, MemorySegment h) {
        if (mh == null) return 0;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment out = ar.allocate(JAVA_INT);
            int ok = (int) mh.invokeExact(h, out);
            if (ok == 0) return 0;
            return out.get(JAVA_INT, 0) & 0xFFFFFFFFL;
        } catch (Throwable t) {
            LOGGER.debug(IT, "named pipe process id lookup failed", t);
            return 0;
        }
    }

    // INVOCA UN HANDLE BOOL(HANDLE) IGNORANDO EL RESULTADO (Disconnect/CloseHandle/Flush)
    private static void invoke0(MethodHandle mh, MemorySegment h) {
        if (mh == null) return;
        try {
            int ignored = (int) mh.invokeExact(h);
        } catch (Throwable t) {
            LOGGER.debug(IT, "native handle op failed", t);
        }
    }

    private static void localFree(MemorySegment p) {
        if (p == null || p.address() == 0 || LOCAL_FREE == null) return;
        try {
            MemorySegment ignored = (MemorySegment) LOCAL_FREE.invokeExact(p);
        } catch (Throwable t) {
            LOGGER.debug(IT, "LocalFree failed", t);
        }
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x: b) {
            s.append(Character.forDigit((x >>> 4) & 0xF, 16));
            s.append(Character.forDigit(x & 0xF, 16));
        }
        return s.toString();
    }

    // CADENA UTF-16 NULL-TERMINADA NATIVA A PARTIR DE UN String JAVA (PARA LPCWSTR DE ENTRADA)
    private static MemorySegment wide(Arena ar, String s) {
        MemorySegment seg = ar.allocate((s.length() + 1L) * 2);
        for (int i = 0; i < s.length(); i++) seg.set(JAVA_SHORT, (long) i * 2, (short) s.charAt(i));
        seg.set(JAVA_SHORT, (long) s.length() * 2, (short) 0);
        return seg;
    }

    // CADENA UTF-16 NULL-TERMINADA APUNTADA POR ptr (LPWSTR), ACOTADA DEFENSIVAMENTE
    private static String wstr(MemorySegment ptr) {
        if (ptr == null || ptr.address() == 0) return "";
        MemorySegment s = ptr.reinterpret(1024);
        StringBuilder b = new StringBuilder(64);
        for (long i = 0; i < 512; i++) {
            char c = (char) (s.get(JAVA_SHORT, i * 2) & 0xFFFF);
            if (c == 0) break;
            b.append(c);
        }
        return b.toString();
    }
}
