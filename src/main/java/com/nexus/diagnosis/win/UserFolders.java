package com.nexus.diagnosis.win;

import java.io.File;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

// CONSULTA LA CARPETA DOCUMENTOS DEL USUARIO ACTUAL, INCLUIDAS REDIRECCIONES DE WINDOWS Y ONEDRIVE.
@SuppressWarnings("restricted")
public final class UserFolders {
    public static final class Desc {
        public static final FunctionDescriptor KNOWN_FOLDER = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FREE = FunctionDescriptor.ofVoid(ADDRESS);

        private Desc() {}
    }

    private UserFolders() {}

    public static File documents() {
        try (Arena arena = Arena.ofConfined()) {
            Linker linker = Linker.nativeLinker();
            MethodHandle folder = linker.downcallHandle(SymbolLookup.libraryLookup("shell32.dll", arena)
                    .findOrThrow("SHGetKnownFolderPath"), Desc.KNOWN_FOLDER);
            MethodHandle free = linker.downcallHandle(SymbolLookup.libraryLookup("ole32.dll", arena)
                    .findOrThrow("CoTaskMemFree"), Desc.FREE);
            MemorySegment guid = arena.allocate(16, 4);
            guid.set(JAVA_INT, 0, 0xFDD39AD0);
            guid.set(JAVA_SHORT, 4, (short) 0x238F);
            guid.set(JAVA_SHORT, 6, (short) 0x46AF);
            byte[] tail = {(byte) 0xAD, (byte) 0xB4, 0x6C, (byte) 0x85, 0x48, 0x03, 0x69, (byte) 0xC7};
            MemorySegment.copy(tail, 0, guid, JAVA_BYTE, 8, tail.length);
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
            LOGGER.warn("Cannot resolve the current user's Documents folder", e);
        }
        return null;
    }
}
