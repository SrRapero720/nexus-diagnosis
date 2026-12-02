package mx.nexus.diagnosis.nativebridge;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

import static java.lang.foreign.MemoryLayout.PathElement.groupElement;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_CHAR;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Verifica las estructuras x64 del icono de bandeja, la imagen del icono y el ciclo de su ventana oculta. */
@DisplayName("Icono del área de notificación")
public class TrayTest {
    @Nested
    @DisplayName("Estructuras x64")
    class Layouts {
        @Test
        @DisplayName("NOTIFYICONDATAW sigue el orden de shellapi.h: 976 bytes con los offsets que usa la bandeja")
        void notifyIconData() {
            // MISMO ORDEN DE CAMPOS QUE shellapi.h. FFM EXIGE EL RELLENO EXPLICITO Y RECHAZA UN CAMPO DESALINEADO
            final StructLayout layout = MemoryLayout.structLayout(JAVA_INT.withName("cbSize"), MemoryLayout.paddingLayout(4),
                    ADDRESS.withName("hWnd"), JAVA_INT.withName("uID"), JAVA_INT.withName("uFlags"), JAVA_INT.withName("uCallbackMessage"),
                    MemoryLayout.paddingLayout(4), ADDRESS.withName("hIcon"), MemoryLayout.sequenceLayout(128, JAVA_CHAR).withName("szTip"),
                    JAVA_INT.withName("dwState"), JAVA_INT.withName("dwStateMask"), MemoryLayout.sequenceLayout(256, JAVA_CHAR).withName("szInfo"),
                    JAVA_INT.withName("uVersion"), MemoryLayout.sequenceLayout(64, JAVA_CHAR).withName("szInfoTitle"),
                    JAVA_INT.withName("dwInfoFlags"), MemoryLayout.structLayout(JAVA_INT, JAVA_SHORT, JAVA_SHORT,
                            MemoryLayout.sequenceLayout(8, JAVA_BYTE)).withName("guidItem"), ADDRESS.withName("hBalloonIcon"));
            assertEquals(Tray.NOTIFY_SIZE, layout.byteSize());
            assertEquals(Tray.OFF_HWND, layout.byteOffset(groupElement("hWnd")));
            assertEquals(Tray.OFF_ID, layout.byteOffset(groupElement("uID")));
            assertEquals(Tray.OFF_FLAGS, layout.byteOffset(groupElement("uFlags")));
            assertEquals(Tray.OFF_CALLBACK, layout.byteOffset(groupElement("uCallbackMessage")));
            assertEquals(Tray.OFF_ICON, layout.byteOffset(groupElement("hIcon")));
            assertEquals(Tray.OFF_TIP, layout.byteOffset(groupElement("szTip")));
            assertEquals(Tray.OFF_VERSION, layout.byteOffset(groupElement("uVersion")));
            assertEquals(128, Tray.TIP_CHARS);
            // VALORES DE offsetof/sizeof IMPRESOS POR MSVC CONTRA EL SDK 10.0.26100
            assertEquals(976, Tray.NOTIFY_SIZE);
            assertEquals(816, layout.byteOffset(groupElement("uVersion")));
            assertEquals(952, layout.byteOffset(groupElement("guidItem")));
            assertEquals(968, layout.byteOffset(groupElement("hBalloonIcon")));
        }

        @Test
        @DisplayName("WNDCLASSEXW y MSG miden 80 y 48 bytes con el procedimiento, la instancia y la clase donde se escriben")
        void windowClassAndMessage() {
            final StructLayout type = MemoryLayout.structLayout(JAVA_INT.withName("cbSize"), JAVA_INT.withName("style"),
                    ADDRESS.withName("lpfnWndProc"), JAVA_INT.withName("cbClsExtra"), JAVA_INT.withName("cbWndExtra"),
                    ADDRESS.withName("hInstance"), ADDRESS.withName("hIcon"), ADDRESS.withName("hCursor"), ADDRESS.withName("hbrBackground"),
                    ADDRESS.withName("lpszMenuName"), ADDRESS.withName("lpszClassName"), ADDRESS.withName("hIconSm"));
            assertEquals(Tray.CLASS_SIZE, type.byteSize());
            assertEquals(Tray.OFF_PROC, type.byteOffset(groupElement("lpfnWndProc")));
            assertEquals(Tray.OFF_INSTANCE, type.byteOffset(groupElement("hInstance")));
            assertEquals(Tray.OFF_CLASS, type.byteOffset(groupElement("lpszClassName")));
            final StructLayout message = MemoryLayout.structLayout(ADDRESS.withName("hwnd"), JAVA_INT.withName("message"),
                    MemoryLayout.paddingLayout(4), ADDRESS.withName("wParam"), ADDRESS.withName("lParam"), JAVA_INT.withName("time"),
                    JAVA_INT.withName("x"), JAVA_INT.withName("y"), MemoryLayout.paddingLayout(4));
            assertEquals(Tray.MESSAGE_SIZE, message.byteSize());
        }
    }

    @Nested
    @DisplayName("Imagen del icono")
    class Image {
        @Test
        @DisplayName("La cabecera declara 32 bpp con alto doble y los píxeles van BGRA de abajo hacia arriba")
        void dibLayout() {
            try (Arena arena = Arena.ofConfined()) {
                // FILA SUPERIOR ROJA OPACA, FILA INFERIOR AZUL SEMITRANSPARENTE
                final int[] argb = {0xFFFF0000, 0xFFFF0000, 0x800000FF, 0x800000FF};
                final MemorySegment image = Tray.dib(arena, argb, 2);
                assertEquals(Tray.DIB_HEADER + 2 * 2 * 4 + 2 * 4, image.byteSize(), "header, pixels and a DWORD-aligned AND mask");
                assertEquals(40, image.get(JAVA_INT, 0));
                assertEquals(2, image.get(JAVA_INT, 4));
                assertEquals(4, image.get(JAVA_INT, 8));
                assertEquals(1, image.get(JAVA_SHORT, 12));
                assertEquals(32, image.get(JAVA_SHORT, 14));
                assertEquals(0, image.get(JAVA_INT, 16), "BI_RGB");
                // LA PRIMERA FILA EN MEMORIA ES LA INFERIOR: B, G, R, A
                assertEquals((byte) 0xFF, image.get(JAVA_BYTE, 40));
                assertEquals((byte) 0x00, image.get(JAVA_BYTE, 42));
                assertEquals((byte) 0x80, image.get(JAVA_BYTE, 43));
                assertEquals((byte) 0x00, image.get(JAVA_BYTE, 48));
                assertEquals((byte) 0xFF, image.get(JAVA_BYTE, 50));
                assertEquals((byte) 0xFF, image.get(JAVA_BYTE, 51));
                for (long offset = 56; offset < image.byteSize(); offset++) assertEquals(0, image.get(JAVA_BYTE, offset), "AND mask");
                assertThrows(IllegalArgumentException.class, () -> Tray.dib(arena, new int[3], 2));
            }
        }
    }

    @Nested
    @DisplayName("Ventana oculta")
    class Window {
        @Test
        @DisplayName("Crea la ventana con su clase propia, construye el icono y se cierra sin dejar el hilo vivo")
        void openAndClose() throws Throwable {
            assumeTrue(System.getProperty("os.name", "").startsWith("Windows") && Tray.available(), "Windows user32 required");
            final AtomicInteger sides = new AtomicInteger();
            final Tray tray = Tray.open("NeXus Diagnosis prueba", side -> {
                sides.set(side);
                final int[] pixels = new int[side * side];
                Arrays.fill(pixels, 0xFF2080FF);
                return pixels;
            }, () -> {}, null, () -> {});
            assertNotNull(tray, "the tray starts on its own thread");
            try {
                // open() YA NO ESPERA A WINDOWS: LA VENTANA APARECE POCO DESPUES EN EL HILO DE LA BANDEJA
                final long deadline = System.nanoTime() + 5_000_000_000L;
                long found = 0;
                try (Arena arena = Arena.ofConfined()) {
                    while ((found = InstanceGuardWindow.find(arena)) == 0 && System.nanoTime() < deadline) Thread.sleep(20);
                }
                assertTrue(found != 0, "the instance guard finds the tray window by class");
                assertTrue(sides.get() >= 16, "Windows asks for at least a 16 px icon");
            } finally {
                tray.close();
            }
            try (Arena arena = Arena.ofConfined()) {
                assertEquals(0, InstanceGuardWindow.find(arena), "closing destroys the window");
            }
            assertNull(Thread.getAllStackTraces().keySet().stream().filter(thread -> thread.getName().equals("nexus-tray") && thread.isAlive())
                    .findFirst().orElse(null), "the message loop thread ends");
        }

        @Test
        @DisplayName("open() vuelve sin esperar y un cierre mientras arranca nunca deja ventana ni icono huérfanos")
        void closeWhileStartingLeavesNothing() throws Throwable {
            assumeTrue(System.getProperty("os.name", "").startsWith("Windows") && Tray.available(), "Windows user32 required");
            final long started = System.nanoTime();
            // EL ICONO TARDA EN DECODIFICARSE: open() NO DEBE ESPERARLO (SE LLAMA DESDE EL HILO FX)
            final Tray tray = Tray.open("NeXus Diagnosis prueba", side -> {
                try { Thread.sleep(300); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
                final int[] pixels = new int[side * side];
                Arrays.fill(pixels, 0xFF2080FF);
                return pixels;
            }, () -> {}, null, () -> {});
            assertTrue((System.nanoTime() - started) / 1_000_000 < 200, "open() returns at once");
            assertNotNull(tray);
            tray.close();
            assertFalse(tray.added(), "the icon is never added after close()");
            try (Arena arena = Arena.ofConfined()) {
                assertEquals(0, InstanceGuardWindow.find(arena), "no window survives a close during start");
            }
            assertNull(Thread.getAllStackTraces().keySet().stream().filter(thread -> thread.getName().equals("nexus-tray") && thread.isAlive())
                    .findFirst().orElse(null), "the tray thread ends");
        }
    }

    // FindWindowW POR CLASE, COMO LO HACE InstanceGuard PARA CEDER EL PRIMER PLANO A LA GUI OCULTA
    private static final class InstanceGuardWindow {
        static long find(final Arena arena) throws Throwable {
            final SymbolLookup lookup = SymbolLookup.libraryLookup("user32.dll", arena);
            final MethodHandle handle = Linker.nativeLinker().downcallHandle(lookup.findOrThrow("FindWindowW"), WindowChrome.Desc.FIND_WINDOW);
            return ((MemorySegment) handle.invokeExact(WinTools.wide(arena, Tray.CLASS), MemorySegment.NULL)).address();
        }
    }
}
