package mx.nexus.diagnosis.nativebridge;

import java.io.File;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.file.Path;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Pattern;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/**
 * Carpetas protegidas para todo lo que escribe o borra el proceso elevado, bajo {@code %ProgramData%\NeXus Diagnosis}.
 * Cada carpeta se abre sin seguir puntos de reanálisis y se exige dueño SYSTEM o Administradores. Una carpeta ajena (de
 * otro dueño, ilegible, archivo o enlace) se aparta con otro nombre y se crea de nuevo, y una DACL alterada se repara.
 * Nunca usa el log: corre antes de que log4j exista y avisa por {@code notes}.
 */
@SuppressWarnings("restricted")
public final class SecureFolder {
    /** Descriptores FFM puros que ForeignFeature registra sin cargar DLL. */
    public static final class Desc {
        /** CreateFileW(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE). */
        public static final FunctionDescriptor OPEN = FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT,
                JAVA_INT, ADDRESS);
        /** CreateDirectoryW(LPCWSTR, LPSECURITY_ATTRIBUTES) y GetFileInformationByHandle(HANDLE, LPBY_HANDLE_FILE_INFORMATION). */
        public static final FunctionDescriptor PAIR = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        /** MoveFileExW(LPCWSTR, LPCWSTR, DWORD). */
        public static final FunctionDescriptor MOVE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT);
        /** CloseHandle(HANDLE). */
        public static final FunctionDescriptor CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        /** LocalFree(HLOCAL). */
        public static final FunctionDescriptor FREE = FunctionDescriptor.of(ADDRESS, ADDRESS);
        /** ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR, DWORD, PSECURITY_DESCRIPTOR*, PULONG). */
        public static final FunctionDescriptor TO_DESCRIPTOR = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        /** ConvertSecurityDescriptorToStringSecurityDescriptorW(PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, LPWSTR*, PULONG). */
        public static final FunctionDescriptor TO_TEXT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS);
        /** GetSecurityInfo(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID*, PSID*, PACL*, PACL*, PSECURITY_DESCRIPTOR*). */
        public static final FunctionDescriptor GET_SECURITY = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS,
                ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        /** SetSecurityInfo(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID, PACL, PACL). */
        public static final FunctionDescriptor SET_SECURITY = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS,
                ADDRESS, ADDRESS, ADDRESS);
        /** GetSecurityDescriptorDacl(PSECURITY_DESCRIPTOR, LPBOOL, PACL*, LPBOOL). */
        public static final FunctionDescriptor DACL = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        /** Captura de GetLastError al abrir, crear y mover. */
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");

        private Desc() {}
    }

    /** Nombre de la carpeta raíz dentro de ProgramData. */
    public static final String ROOT = "NeXus Diagnosis";
    // RAIZ: SYSTEM Y ADMINISTRADORES CON CONTROL TOTAL HEREDABLE, LOS USUARIOS AUTENTICADOS SOLO LISTAN ESTA CARPETA
    static final String ROOT_SDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;AU)";
    // DUEÑOS ACEPTADOS (ALIAS SDDL): UNA CARPETA DE OTRO DUEÑO LA CREO ALGUIEN SIN PRIVILEGIOS
    static final Set<String> TRUSTED = Set.of("BA", "SY");
    // SUBCARPETA: SOLO EL DUEÑO EXPLICITO (LA POLITICA "CREADOR DEL OBJETO" NO LO CAMBIA) Y LA DACL HEREDADA DEL PADRE
    private static final String OWNER_ONLY = "O:BA";
    private static final Pattern SID = Pattern.compile("S-1-\\d{1,13}(-\\d{1,10}){1,15}");
    // ACCESOS, COMPARTICION, APERTURA Y ATRIBUTOS DE CreateFileW. LA COMPARTICION TOTAL DEJA APARTAR LA CARPETA ABIERTA
    private static final int READ_CONTROL = 0x0002_0000, WRITE_DAC = 0x0004_0000, READ_ATTRIBUTES = 0x80, SHARE_ALL = 7,
            OPEN_EXISTING = 3, BACKUP_SEMANTICS = 0x0200_0000, OPEN_REPARSE_POINT = 0x0020_0000, ATTRIBUTE_DIRECTORY = 0x10,
            ATTRIBUTE_REPARSE_POINT = 0x400;
    // SEGURIDAD: SE_FILE_OBJECT, OWNER/DACL/PROTECTED_DACL_SECURITY_INFORMATION Y SDDL_REVISION_1
    private static final int FILE_OBJECT = 1, OWNER_INFO = 1, DACL_INFO = 4, PROTECTED_DACL = 0x8000_0000, SDDL_REVISION = 1;
    private static final int FILE_NOT_FOUND = 2, PATH_NOT_FOUND = 3, ALREADY_EXISTS = 183, ATTEMPTS = 6;
    // SECURITY_ATTRIBUTES x64 (24): nLength@0, lpSecurityDescriptor@8. BY_HANDLE_FILE_INFORMATION (52): dwFileAttributes@0
    private static final long SA_SIZE = 24, SA_DESCRIPTOR = 8, INFO_SIZE = 52;

    private static final StructLayout STATE = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = STATE.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));
    private static final MethodHandle OPEN, CREATE, INFO, MOVE, CLOSE, FREE, TO_DESCRIPTOR, TO_TEXT, GET_SECURITY, SET_SECURITY, DACL;

    static {
        MethodHandle open, create = null, info = null, move = null, close = null, free = null, toDescriptor = null,
                toText = null, getSecurity = null, setSecurity = null, dacl = null;
        try {
            final Linker linker = Linker.nativeLinker();
            final SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            final SymbolLookup advapi = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            open = linker.downcallHandle(kernel.findOrThrow("CreateFileW"), Desc.OPEN, Desc.CAPTURE);
            create = linker.downcallHandle(kernel.findOrThrow("CreateDirectoryW"), Desc.PAIR, Desc.CAPTURE);
            info = linker.downcallHandle(kernel.findOrThrow("GetFileInformationByHandle"), Desc.PAIR);
            move = linker.downcallHandle(kernel.findOrThrow("MoveFileExW"), Desc.MOVE, Desc.CAPTURE);
            close = linker.downcallHandle(kernel.findOrThrow("CloseHandle"), Desc.CLOSE);
            free = linker.downcallHandle(kernel.findOrThrow("LocalFree"), Desc.FREE);
            toDescriptor = linker.downcallHandle(advapi.findOrThrow("ConvertStringSecurityDescriptorToSecurityDescriptorW"), Desc.TO_DESCRIPTOR);
            toText = linker.downcallHandle(advapi.findOrThrow("ConvertSecurityDescriptorToStringSecurityDescriptorW"), Desc.TO_TEXT);
            getSecurity = linker.downcallHandle(advapi.findOrThrow("GetSecurityInfo"), Desc.GET_SECURITY);
            setSecurity = linker.downcallHandle(advapi.findOrThrow("SetSecurityInfo"), Desc.SET_SECURITY);
            dacl = linker.downcallHandle(advapi.findOrThrow("GetSecurityDescriptorDacl"), Desc.DACL);
        } catch (Throwable unavailable) {
            // SIN ENLACES NO HAY CARPETA PROTEGIDA: root() LO INFORMA Y EL LLAMADOR NO ESCRIBE NADA
            open = null;
        }
        OPEN = open;
        CREATE = create;
        INFO = info;
        MOVE = move;
        CLOSE = close;
        FREE = free;
        TO_DESCRIPTOR = toDescriptor;
        TO_TEXT = toText;
        GET_SECURITY = getSecurity;
        SET_SECURITY = setSecurity;
        DACL = dacl;
    }

    private SecureFolder() {}

    /** Indica si las funciones de kernel32 y advapi32 quedaron enlazadas. */
    public static boolean available() {
        return OPEN != null;
    }

    /**
     * Devuelve la raíz {@code %ProgramData%\NeXus Diagnosis} creada o reparada. ProgramData sale de la carpeta conocida y
     * ningún componente de su ruta puede ser un punto de reanálisis.
     *
     * @throws IOException si la raíz no se puede asegurar
     */
    public static Path root(final Consumer<String> notes) throws IOException {
        if (!available()) throw new IOException("Folder security bindings are unavailable");
        final File data = UserFolders.programData();
        if (data == null) throw new IOException("The ProgramData known folder is unavailable");
        final Path programData = Path.of(data.getPath()).toAbsolutePath().normalize();
        try (Arena arena = Arena.ofConfined()) {
            for (Path part = programData; part != null; part = part.getParent()) {
                final MemorySegment state = arena.allocate(STATE);
                final MemorySegment handle = open(arena, state, part, READ_ATTRIBUTES);
                if (handle == null) throw new IOException("Cannot open " + part + " (error " + (int) LAST_ERROR.get(state, 0L) + ")");
                try {
                    if ((attributes(arena, handle) & ATTRIBUTE_REPARSE_POINT) != 0) throw new IOException(part + " is a reparse point");
                } finally { close(handle); }
            }
        } catch (IOException failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IOException("Cannot inspect " + programData + ": " + failure.getMessage(), failure);
        }
        return secure(programData.resolve(ROOT), ROOT_SDDL, TRUSTED, notes);
    }

    /**
     * Devuelve la subcarpeta {@code name} de una carpeta ya asegurada, creada o reparada. Con {@code sddl} null hereda la
     * DACL del padre y solo se verifica que sea una carpeta real de Administradores.
     *
     * @throws IOException si la carpeta no se puede asegurar
     */
    public static Path child(final Path parent, final String name, final String sddl, final Consumer<String> notes) throws IOException {
        if (name == null || name.isEmpty() || name.equals(".") || name.equals("..") || name.chars().anyMatch(c -> c == '\\' || c == '/' || c == ':'))
            throw new IllegalArgumentException("Invalid folder name");
        return secure(parent.resolve(name), sddl == null ? OWNER_ONLY : sddl, TRUSTED, notes);
    }

    /** Devuelve el descriptor de la carpeta de un usuario: SYSTEM y Administradores con control total y el usuario solo lectura. */
    public static String user(final String sid) {
        if (sid == null || !SID.matcher(sid).matches()) throw new IllegalArgumentException("Invalid user SID");
        return "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;" + sid + ")";
    }

    // ABRE SIN SEGUIR ENLACES, CREA LO QUE FALTA, APARTA LO AJENO Y REPARA LA DACL (SI sddl TRAE UNA). LOS INTENTOS ACOTAN A
    // QUIEN COMPITE CREANDO LA MISMA CARPETA. DE PAQUETE PARA PROBARLO SIN ELEVACION CON EL SID DEL USUARIO DE LAS PRUEBAS
    static Path secure(final Path path, final String sddl, final Set<String> owners, final Consumer<String> notes) throws IOException {
        if (!available()) throw new IOException("Folder security bindings are unavailable");
        try (Arena arena = Arena.ofConfined()) {
            final MemorySegment wanted = descriptor(arena, sddl);
            try {
                final String dacl = text(arena, wanted, DACL_INFO), expected = dacl.startsWith("D:") ? normal(dacl) : null;
                for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
                    final MemorySegment state = arena.allocate(STATE);
                    final MemorySegment handle = open(arena, state, path, READ_CONTROL | (expected == null ? 0 : WRITE_DAC));
                    if (handle == null) {
                        final int error = (int) LAST_ERROR.get(state, 0L);
                        if (error == FILE_NOT_FOUND || error == PATH_NOT_FOUND) create(arena, path, wanted);
                        else aside(arena, path, "it cannot be opened (error " + error + ")", notes);
                        continue;
                    }
                    String problem;
                    try {
                        problem = (attributes(arena, handle) & (ATTRIBUTE_DIRECTORY | ATTRIBUTE_REPARSE_POINT)) != ATTRIBUTE_DIRECTORY
                                ? "it is a link or a file" : null;
                        if (problem == null) {
                            final MemorySegment out = arena.allocate(ADDRESS);
                            final int code = (int) GET_SECURITY.invokeExact(handle, FILE_OBJECT, OWNER_INFO | DACL_INFO, MemorySegment.NULL,
                                    MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL, out);
                            if (code != 0) throw new IOException("GetSecurityInfo failed on " + path + " (error " + code + ")");
                            final MemorySegment current = out.get(ADDRESS, 0);
                            try {
                                final String owner = text(arena, current, OWNER_INFO).replaceFirst("^O:", "");
                                if (!owners.contains(owner)) problem = "its owner is " + (owner.isEmpty() ? "missing" : owner);
                                else if (expected != null && !expected.equals(normal(text(arena, current, DACL_INFO)))) {
                                    repair(arena, handle, wanted, path);
                                    notes.accept("Repaired the permissions of " + path);
                                }
                            } finally { free(current); }
                        }
                    } finally { close(handle); }
                    if (problem == null) return path;
                    aside(arena, path, problem, notes);
                }
            } finally { free(wanted); }
        } catch (IOException failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IOException("Cannot secure " + path + ": " + failure.getMessage(), failure);
        }
        throw new IOException("Cannot secure " + path + ": another process keeps replacing it");
    }

    // DACL EN TEXTO SIN LAS MARCAS DE HERENCIA AUTOMATICA (AI, AR): LA PROTECCION (P) Y LAS ENTRADAS SON LO QUE IMPORTA
    static String normal(final String dacl) {
        final int open = dacl.indexOf('(');
        if (!dacl.startsWith("D:") || open < 0) return dacl;
        return (dacl.substring(2, open).contains("P") ? "D:P" : "D:") + dacl.substring(open);
    }

    // HANDLE DE LA CARPETA SIN SEGUIR PUNTOS DE REANALISIS, O null CON EL ERROR EN state
    private static MemorySegment open(final Arena arena, final MemorySegment state, final Path path, final int access) throws Throwable {
        final MemorySegment handle = (MemorySegment) OPEN.invokeExact(state, WinTools.wide(arena, path.toString()), access, SHARE_ALL,
                MemorySegment.NULL, OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT, MemorySegment.NULL);
        return handle.address() == 0 || handle.address() == -1L ? null : handle;
    }

    private static int attributes(final Arena arena, final MemorySegment handle) throws Throwable {
        final MemorySegment info = arena.allocate(INFO_SIZE, 4);
        if ((int) INFO.invokeExact(handle, info) == 0) throw new IOException("GetFileInformationByHandle failed");
        return info.get(JAVA_INT, 0);
    }

    // CREA LA CARPETA CON EL DESCRIPTOR PEDIDO. SIN DACL EN EL, LA HEREDA DEL PADRE. SI OTRO LA CREO ANTES, LA SIGUIENTE VUELTA LA VERIFICA
    private static void create(final Arena arena, final Path path, final MemorySegment descriptor) throws Throwable {
        final MemorySegment attributes = arena.allocate(SA_SIZE, 8);
        attributes.set(JAVA_INT, 0, (int) SA_SIZE);
        attributes.set(ADDRESS, SA_DESCRIPTOR, descriptor);
        final MemorySegment state = arena.allocate(STATE);
        if ((int) CREATE.invokeExact(state, WinTools.wide(arena, path.toString()), attributes) != 0) return;
        final int error = (int) LAST_ERROR.get(state, 0L);
        if (error != ALREADY_EXISTS) throw new IOException("CreateDirectoryW failed on " + path + " (error " + error + ")");
    }

    // RENOMBRA DENTRO DEL MISMO PADRE LO QUE OCUPA EL NOMBRE: MoveFileExW MUEVE EL ENLACE O LA CARPETA, NUNCA SU CONTENIDO NI SU DESTINO
    private static void aside(final Arena arena, final Path path, final String reason, final Consumer<String> notes) throws Throwable {
        final Path moved = path.resolveSibling(path.getFileName() + ".untrusted-" + System.currentTimeMillis());
        final MemorySegment state = arena.allocate(STATE);
        if ((int) MOVE.invokeExact(state, WinTools.wide(arena, path.toString()), WinTools.wide(arena, moved.toString()), 0) == 0)
            throw new IOException("Cannot move aside " + path + " because " + reason + " (error " + (int) LAST_ERROR.get(state, 0L) + ")");
        notes.accept("Moved " + path + " aside to " + moved.getFileName() + " because " + reason);
    }

    // DACL PROTEGIDA DEL DESCRIPTOR ESPERADO. SetSecurityInfo LA PROPAGA A LO QUE YA HABIA DENTRO
    private static void repair(final Arena arena, final MemorySegment handle, final MemorySegment descriptor, final Path path) throws Throwable {
        final MemorySegment present = arena.allocate(JAVA_INT), list = arena.allocate(ADDRESS), defaulted = arena.allocate(JAVA_INT);
        if ((int) DACL.invokeExact(descriptor, present, list, defaulted) == 0 || present.get(JAVA_INT, 0) == 0)
            throw new IOException("The expected descriptor has no DACL");
        final int code = (int) SET_SECURITY.invokeExact(handle, FILE_OBJECT, DACL_INFO | PROTECTED_DACL, MemorySegment.NULL, MemorySegment.NULL,
                list.get(ADDRESS, 0), MemorySegment.NULL);
        if (code != 0) throw new IOException("SetSecurityInfo failed on " + path + " (error " + code + ")");
    }

    private static MemorySegment descriptor(final Arena arena, final String sddl) throws Throwable {
        final MemorySegment out = arena.allocate(ADDRESS);
        if ((int) TO_DESCRIPTOR.invokeExact(WinTools.wide(arena, sddl), SDDL_REVISION, out, MemorySegment.NULL) == 0)
            throw new IOException("Invalid security descriptor " + sddl);
        return out.get(ADDRESS, 0);
    }

    private static String text(final Arena arena, final MemorySegment descriptor, final int information) throws Throwable {
        final MemorySegment out = arena.allocate(ADDRESS);
        if ((int) TO_TEXT.invokeExact(descriptor, SDDL_REVISION, information, out, MemorySegment.NULL) == 0)
            throw new IOException("Cannot read a security descriptor");
        final MemorySegment value = out.get(ADDRESS, 0);
        try {
            return WinTools.wstr(value);
        } finally { free(value); }
    }

    private static void close(final MemorySegment handle) throws Throwable {
        final int ignored = (int) CLOSE.invokeExact(handle);
    }

    private static void free(final MemorySegment memory) throws Throwable {
        if (memory.address() != 0) {
            final MemorySegment ignored = (MemorySegment) FREE.invokeExact(memory);
        }
    }
}
