package mx.nexus.diagnosis.nativebridge;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

// CONSULTA ELEVACIÓN, TIPO DE TOKEN Y PERTENENCIA A GRUPOS POR SID SIN LANZAR PROCESOS.
// LA ELEVACIÓN Y SU TIPO SE CONSERVAN DURANTE LA VIDA DEL PROCESO.
@SuppressWarnings("restricted")
public final class Privilege {
    private static final Marker IT = MarkerManager.getMarker(Privilege.class.getSimpleName());

    // ACCESOS DEL TOKEN: QUERY PARA LEER ELEVACION, DUPLICATE PARA CheckTokenMembership (NECESITA IMPERSONACION)
    private static final int TOKEN_QUERY = 0x0008, TOKEN_DUPLICATE = 0x0002;
    // TOKEN_INFORMATION_CLASS: TokenElevationType 18, TokenElevation 20. SecurityImpersonation = 2
    private static final int TOKEN_USER = 1, TOKEN_ELEVATION_TYPE = 18, TOKEN_ELEVATION = 20, SECURITY_IMPERSONATION = 2;

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor CUR_PROC = FunctionDescriptor.of(ADDRESS);
        public static final FunctionDescriptor INT_PTR = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor LOCAL_FREE = FunctionDescriptor.of(ADDRESS, ADDRESS);
        // OpenProcessToken, DuplicateToken
        public static final FunctionDescriptor TOKEN_OP = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor TOKEN_INFO = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor CHECK = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor CONV_SID = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle CUR_PROC, OPEN_TOKEN, GET_TOKEN_INFO, DUP_TOKEN, CHECK_MEMBER,
            CONVERT_SID, SID_TEXT, CLOSE_HANDLE, LOCAL_FREE;
    // ELEVACION CALCULADA UNA VEZ EN EL ARRANQUE: [0]=ELEVADO(0/1), [1]=TOKEN_ELEVATION_TYPE(1/2/3, 0 SI FALLA)
    private static final boolean ELEVATED;
    private static final int ELEV_TYPE;

    static {
        MethodHandle cur = null, open = null, info = null, dup = null, check = null,
                conv = null, text = null, close = null, lfree = null;
        try {
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            SymbolLookup k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            cur = LINKER.downcallHandle(k32.findOrThrow("GetCurrentProcess"), Desc.CUR_PROC);
            close = LINKER.downcallHandle(k32.findOrThrow("CloseHandle"), Desc.INT_PTR);
            lfree = LINKER.downcallHandle(k32.findOrThrow("LocalFree"), Desc.LOCAL_FREE);
            open = LINKER.downcallHandle(adv.findOrThrow("OpenProcessToken"), Desc.TOKEN_OP);
            info = LINKER.downcallHandle(adv.findOrThrow("GetTokenInformation"), Desc.TOKEN_INFO);
            dup = LINKER.downcallHandle(adv.findOrThrow("DuplicateToken"), Desc.TOKEN_OP);
            check = LINKER.downcallHandle(adv.findOrThrow("CheckTokenMembership"), Desc.CHECK);
            conv = LINKER.downcallHandle(adv.findOrThrow("ConvertStringSidToSidW"), Desc.CONV_SID);
            text = LINKER.downcallHandle(adv.findOrThrow("ConvertSidToStringSidW"), Desc.CONV_SID);
            LOGGER.info(IT, "Native privilege bound (advapi32 token, kernel32 handle)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native privilege unavailable: {}", t.toString());
        }
        CUR_PROC = cur;
        OPEN_TOKEN = open;
        GET_TOKEN_INFO = info;
        DUP_TOKEN = dup;
        CHECK_MEMBER = check;
        CONVERT_SID = conv;
        SID_TEXT = text;
        CLOSE_HANDLE = close;
        LOCAL_FREE = lfree;

        // LEE LA ELEVACION UNA SOLA VEZ CON LOS HANDLES LOCALES; SI EL BINDING FALLO QUEDA EN "NO ELEVADO"
        boolean elev = false;
        int type = 0;
        if (cur != null && open != null && info != null && close != null) {
            int[] r = readElevation(cur, open, info, close);
            elev = r[0] != 0;
            type = r[1];
        }
        ELEVATED = elev;
        ELEV_TYPE = type;
        LOGGER.info(IT, "Process elevation: elevated={} type={}", ELEVATED, typeName(ELEV_TYPE));
    }

    private Privilege() {}

    // TIPO DE ELEVACION DEL TOKEN (TOKEN_ELEVATION_TYPE); UNKNOWN SI EL ENLACE NATIVO NO ESTA DISPONIBLE.
    public enum Type {DEFAULT, FULL, LIMITED, UNKNOWN}

    // INDICA SI EL ENLACE NATIVO CONTRA ADVAPI32/KERNEL32 QUEDO ENLAZADO.
    public static boolean available() {
        return OPEN_TOKEN != null && GET_TOKEN_INFO != null;
    }

    // INDICA SI EL PROCESO CORRE ELEVADO (TOKENELEVATION.TOKENISELEVATED). CACHEADO PARA LA VIDA DEL PROCESO.
    public static boolean elevated() {
        return ELEVATED;
    }

    // TIPO DE ELEVACION CACHEADO: FULL/LIMITED EN CUENTAS CON UAC DE ADMINISTRADOR, DEFAULT EN EL RESTO.
    public static Type type() {
        return switch (ELEV_TYPE) {
            case 1 -> Type.DEFAULT;
            case 2 -> Type.FULL;
            case 3 -> Type.LIMITED;
            default -> Type.UNKNOWN;
        };
    }

    // COMPRUEBA PERTENENCIA AL SID SDDL MEDIANTE UN TOKEN DE SUPLANTACIÓN Y LIBERA LOS RECURSOS.
    // DEVUELVE FALSE SI FALTAN ENLACES NATIVOS O EL SID ES INVÁLIDO.
    public static boolean memberOf(String sidString) {
        if (CONVERT_SID == null || CHECK_MEMBER == null || DUP_TOKEN == null || CUR_PROC == null) return false;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment sidOut = ar.allocate(ADDRESS);
            int okSid;
            try {
                okSid = (int) CONVERT_SID.invokeExact(WinTools.wide(ar, sidString), sidOut);
            } catch (Throwable t) {
                return false;
            }
            if (okSid == 0) return false;
            MemorySegment sid = sidOut.get(ADDRESS, 0);
            MemorySegment token = MemorySegment.NULL, imp = MemorySegment.NULL;
            try {
                MemorySegment procHandle = (MemorySegment) CUR_PROC.invokeExact();   // PSEUDO-HANDLE: NO SE CIERRA
                MemorySegment tokenOut = ar.allocate(ADDRESS);
                if ((int) OPEN_TOKEN.invokeExact(procHandle, TOKEN_QUERY | TOKEN_DUPLICATE, tokenOut) == 0)
                    return false;
                token = tokenOut.get(ADDRESS, 0);
                MemorySegment impOut = ar.allocate(ADDRESS);
                if ((int) DUP_TOKEN.invokeExact(token, SECURITY_IMPERSONATION, impOut) == 0) return false;
                imp = impOut.get(ADDRESS, 0);
                MemorySegment isMember = ar.allocate(JAVA_INT);
                int rc = (int) CHECK_MEMBER.invokeExact(imp, sid, isMember);
                return rc != 0 && isMember.get(JAVA_INT, 0) != 0;
            } catch (Throwable t) {
                LOGGER.debug(IT, "CheckTokenMembership failed for {}", sidString, t);
                return false;
            } finally {
                closeHandle(imp);
                closeHandle(token);
                localFree(sid);
            }
        }
    }

    /** SID en texto (S-1-5-…) del usuario dueño del token del proceso, o null si Windows no lo entrega. */
    public static String user() {
        if (SID_TEXT == null || CUR_PROC == null) return null;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment tokenOut = ar.allocate(ADDRESS);
            if ((int) OPEN_TOKEN.invokeExact((MemorySegment) CUR_PROC.invokeExact(), TOKEN_QUERY, tokenOut) == 0) return null;
            MemorySegment token = tokenOut.get(ADDRESS, 0);
            try {
                // TOKEN_USER: SID_AND_ATTRIBUTES CON EL PUNTERO AL SID @0; 256 BYTES CUBREN EL SID MAXIMO (68)
                MemorySegment info = ar.allocate(256, 8), size = ar.allocate(JAVA_INT);
                if ((int) GET_TOKEN_INFO.invokeExact(token, TOKEN_USER, info, 256, size) == 0) return null;
                MemorySegment textOut = ar.allocate(ADDRESS);
                if ((int) SID_TEXT.invokeExact(info.get(ADDRESS, 0), textOut) == 0) return null;
                MemorySegment text = textOut.get(ADDRESS, 0);
                try {
                    return WinTools.wstr(text);
                } finally {
                    localFree(text);
                }
            } finally {
                closeHandle(token);
            }
        } catch (Throwable t) {
            LOGGER.warn(IT, "Token user SID unavailable", t);
            return null;
        }
    }

    // ===================== HELPERS NATIVOS =====================

    // LEE TokenElevation Y TokenElevationType CON LOS HANDLES DADOS; DEVUELVE [ELEVADO, TIPO]
    private static int[] readElevation(MethodHandle cur, MethodHandle open, MethodHandle info, MethodHandle close) {
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment procHandle = (MemorySegment) cur.invokeExact();   // PSEUDO-HANDLE DE GetCurrentProcess
            MemorySegment tokenOut = ar.allocate(ADDRESS);
            if ((int) open.invokeExact(procHandle, TOKEN_QUERY, tokenOut) == 0) return new int[]{0, 0};
            MemorySegment token = tokenOut.get(ADDRESS, 0);
            try {
                MemorySegment buf = ar.allocate(JAVA_INT);
                MemorySegment ret = ar.allocate(JAVA_INT);
                int elevated = 0, type = 0;
                if ((int) info.invokeExact(token, TOKEN_ELEVATION, buf, 4, ret) != 0) elevated = buf.get(JAVA_INT, 0);
                if ((int) info.invokeExact(token, TOKEN_ELEVATION_TYPE, buf, 4, ret) != 0) type = buf.get(JAVA_INT, 0);
                return new int[]{elevated != 0 ? 1 : 0, type};
            } finally {
                try {
                    int ignored = (int) close.invokeExact(token);
                } catch (Throwable t) {
                    LOGGER.debug(IT, "CloseHandle(token) failed", t);
                }
            }
        } catch (Throwable t) {
            LOGGER.warn(IT, "readElevation failed: {}", t.toString());
            return new int[]{0, 0};
        }
    }

    private static String typeName(int raw) {
        return switch (raw) {
            case 1 -> "DEFAULT";
            case 2 -> "FULL";
            case 3 -> "LIMITED";
            default -> "UNKNOWN";
        };
    }

    private static void closeHandle(MemorySegment h) {
        if (h == null || h.address() == 0 || CLOSE_HANDLE == null) return;
        try {
            int ignored = (int) CLOSE_HANDLE.invokeExact(h);
        } catch (Throwable t) {
            LOGGER.debug(IT, "CloseHandle failed", t);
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

}
