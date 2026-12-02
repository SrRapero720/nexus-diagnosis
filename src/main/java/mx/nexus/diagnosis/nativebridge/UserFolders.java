package mx.nexus.diagnosis.nativebridge;

import java.io.File;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

/** Carpetas conocidas de Windows vía SHGetKnownFolderPath, incluidas redirecciones de Documentos y OneDrive. Las rutas del sistema nunca se toman del entorno. */
@SuppressWarnings("restricted")
public final class UserFolders {
    /** Descriptores FFM puros que ForeignFeature lee sin cargar la DLL. */
    public static final class Desc {
        public static final FunctionDescriptor KNOWN_FOLDER = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FREE = FunctionDescriptor.ofVoid(ADDRESS);

        private Desc() {}
    }

    private UserFolders() {}

    /** Carpeta Documentos del usuario actual, o null si Windows no la resuelve. */
    public static File documents() {
        return known(0xFDD39AD0, 0x238F, 0x46AF, new byte[]{(byte) 0xAD, (byte) 0xB4, 0x6C, (byte) 0x85, 0x48, 0x03, 0x69, (byte) 0xC7});
    }

    /** Carpeta System32 de Windows, o null si Windows no la resuelve. */
    public static File system() {
        return known(0x1AC14E77, 0x02E7, 0x4E5D, new byte[]{(byte) 0xB7, 0x44, 0x2E, (byte) 0xB1, (byte) 0xAE, 0x51, (byte) 0x98, (byte) 0xB7});
    }

    /** Carpeta Program Files nativa del sistema, o null si Windows no la resuelve. */
    public static File programFiles() {
        return known(0x905E63B6, 0xC1BF, 0x494E, new byte[]{(byte) 0xB2, (byte) 0x9C, 0x65, (byte) 0xB7, 0x32, (byte) 0xD3, (byte) 0xD2, 0x1A});
    }

    /** Perfil del usuario según ProfileList de HKLM (no redirigible desde HKCU), o null si Windows no lo resuelve. */
    public static File profile() {
        return known(0x5E6C858F, 0x0E22, 0x4760, new byte[]{(byte) 0x9A, (byte) 0xFE, (byte) 0xEA, 0x33, 0x17, (byte) 0xB6, 0x71, 0x73});
    }

    /** Carpeta ProgramData del sistema, o null si Windows no la resuelve. */
    public static File programData() {
        return known(0x62AB5D82, 0xFDC1, 0x4DC3, new byte[]{(byte) 0xA9, (byte) 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, (byte) 0x97});
    }

    /** Menú Inicio\Programas común a todos los usuarios, o null si Windows no lo resuelve. */
    public static File commonPrograms() {
        return known(0x0139D44E, 0x6AFE, 0x49F2, new byte[]{(byte) 0x86, (byte) 0x90, 0x3D, (byte) 0xAF, (byte) 0xCA, (byte) 0xE6, (byte) 0xFF, (byte) 0xB8});
    }

    /** Escritorio del usuario del proceso (el elevado durante la instalación), o null si Windows no lo resuelve. */
    public static File desktop() {
        return known(0xB4BFCC3A, 0xDB2C, 0x424C, new byte[]{(byte) 0xB0, 0x29, 0x7F, (byte) 0xE9, (byte) 0x9A, (byte) 0x87, (byte) 0xC6, 0x41});
    }

    private static File known(int data1, int data2, int data3, byte[] data4) {
        try (Arena arena = Arena.ofConfined()) {
            Linker linker = Linker.nativeLinker();
            MethodHandle folder = linker.downcallHandle(SymbolLookup.libraryLookup("shell32.dll", arena)
                    .findOrThrow("SHGetKnownFolderPath"), Desc.KNOWN_FOLDER);
            MethodHandle free = linker.downcallHandle(SymbolLookup.libraryLookup("ole32.dll", arena)
                    .findOrThrow("CoTaskMemFree"), Desc.FREE);
            MemorySegment guid = arena.allocate(16, 4);
            guid.set(JAVA_INT, 0, data1);
            guid.set(JAVA_SHORT, 4, (short) data2);
            guid.set(JAVA_SHORT, 6, (short) data3);
            MemorySegment.copy(data4, 0, guid, JAVA_BYTE, 8, data4.length);
            MemorySegment out = arena.allocate(ADDRESS);
            try {
                int code = (int) folder.invokeExact(guid, 0, MemorySegment.NULL, out);
                if (code != 0 || out.get(ADDRESS, 0).address() == 0) return null;
                MemorySegment path = out.get(ADDRESS, 0).reinterpret(65536);
                StringBuilder value = new StringBuilder();
                for (long offset = 0; offset < path.byteSize(); offset += 2) {
                    char c = (char) (path.get(JAVA_SHORT, offset) & 0xFFFF);
                    if (c == 0) {
                        File directory = new File(value.toString());
                        return directory.isDirectory() ? directory : null;
                    }
                    value.append(c);
                }
            } finally {
                free.invokeExact(out.get(ADDRESS, 0));
            }
        } catch (Throwable e) {
            // CrashReporter LO CONSULTA ANTES DE QUE EXISTA LOG4J
            if (LOGGER != null) LOGGER.warn("Cannot resolve Windows known folder {}", Integer.toHexString(data1), e);
        }
        return null;
    }
}
