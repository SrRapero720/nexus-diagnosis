package mx.nexus.diagnosis.boot;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import mx.nexus.diagnosis.nativebridge.Privilege;
import java.lang.foreign.Arena;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.nio.file.Path;
import org.junit.jupiter.api.io.TempDir;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class InstanceGuardTest {
    public static void main(String[] args) {
        System.exit(InstanceGuard.allowLaunch(new String[0]) ? 1 : 0);
    }

    @Test
    @Timeout(15)
    void securedGuiEventWorksAcrossProcessesAndWorkingDirectories(@TempDir Path folder) throws Throwable {
        try (NativeObjects objects = new NativeObjects()) {
            try {
                assertTrue(InstanceGuard.registerGui());
                // SOLO LA GUI ELEVADA PUEDE FIJAR EL DUEÑO DE SU MARCADOR
                assertEquals(Privilege.elevated(), InstanceGuard.trusted(ProcessHandle.current().pid()));
                Process child = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java.exe").toString(),
                        "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
                        InstanceGuardTest.class.getName()).directory(folder.toFile()).inheritIO().start();
                try {
                    assertTrue(child.waitFor(10, TimeUnit.SECONDS));
                    assertEquals(0, child.exitValue(), "another process must activate the GUI before reaching UAC");
                } finally { if (child.isAlive()) child.destroyForcibly(); }
            } finally { InstanceGuard.close(); }
        }
    }
    @Test
    @Timeout(15)
    void onlyAnElevatedProcessCanAskTheGuiToQuit() throws Throwable {
        try (NativeObjects objects = new NativeObjects()) {
            try {
                assertTrue(InstanceGuard.registerGui());
                assertTrue(InstanceGuard.running());
                CountDownLatch quit = new CountDownLatch(1);
                InstanceGuard.listen(() -> {}, quit::countDown);
                boolean elevated = Privilege.elevated();
                assertEquals(elevated, InstanceGuard.requestQuit(), "the quit event must reject non-elevated callers");
                if (elevated) assertTrue(quit.await(5, TimeUnit.SECONDS));
            } finally {
                InstanceGuard.close();
                // LOS HILOS DE ESCUCHA LIBERAN LOS EVENTOS EN <=1 s; OTRA PRUEBA LOS REGISTRA DESPUES
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (InstanceGuard.running() && System.nanoTime() < deadline) Thread.sleep(50);
            }
        }
    }

    @Test
    @DisplayName("Solo el proceso con el marcador de Administradores recibe el primer plano")
    void foregroundOnlyGoesToTheVerifiedGui() throws Throwable {
        try (NativeObjects objects = new NativeObjects()) {
            long self = ProcessHandle.current().pid();
            assertFalse(InstanceGuard.trusted(self), "a window owner without its marker is not NeXus");
            assertFalse(InstanceGuard.trusted(0));
            // UN IMPOSTOR SIN ELEVAR CREA EL MARCADOR CON SU PROPIO DUEÑO: SE RECHAZA. ELEVADO, EL DUEÑO POR DEFECTO ES BA
            MemorySegment marker = (MemorySegment) objects.createEvent.invokeExact(MemorySegment.NULL,
                    objects.wide(InstanceGuard.GUI_MARKER + self), 0, 0x00120002);
            assertNotEquals(0, marker.address());
            try {
                assertEquals(Privilege.elevated(), InstanceGuard.trusted(self));
            } finally { objects.close.invoke(marker); }
        }
    }

    @Test
    void helperAndSelfTestDoNotParticipateInTheGuiHandshake() {
        assertTrue(InstanceGuard.excluded(new String[]{"--helper=abc", "--parent=1"}));
        assertTrue(InstanceGuard.excluded(new String[]{"--self-test"}));
        assertTrue(InstanceGuard.excluded(new String[]{"--install=C:\\Program Files\\NeXus Diagnosis\\.setup\\uninstall.exe"}));
        assertTrue(InstanceGuard.excluded(new String[]{"--uninstall"}));
        assumeFalse(Boolean.parseBoolean(System.getenv("NEXUS_SMOKE")));
        assertFalse(InstanceGuard.excluded(new String[]{"--parent=1"}));
        assertFalse(InstanceGuard.excluded(null));
    }

    @Test
    void runningGuiIsSignalledBeforeAnyElevationOrPathComparison() throws Throwable {
        try (NativeObjects objects = new NativeObjects()) {
            MemorySegment event = objects.event();
            try {
                assertFalse(InstanceGuard.allowLaunch(new String[0]));
                assertEquals(0, (int) objects.wait.invokeExact(event, 0));
                assertTrue(InstanceGuard.allowLaunch(new String[]{"--helper=fixture"}));
            } finally { objects.close.invoke(event); }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "--elevated-start"})
    @Timeout(5)
    void aSecondColdLaunchWaitsForTheFirstGuiInsteadOfOpeningAnotherUac(String argument) throws Throwable {
        if (!argument.isEmpty()) assumeFalse(Privilege.elevated(), "the manual switch test needs a non-elevated caller");
        try (NativeObjects objects = new NativeObjects(); var worker = Executors.newSingleThreadExecutor()) {
            MemorySegment pending = (MemorySegment) objects.createMutex.invokeExact(MemorySegment.NULL,
                    objects.wide(InstanceGuard.STARTUP_MUTEX), 0, 0x00100000);
            assertNotEquals(0, pending.address());
            try {
                String[] args = argument.isEmpty() ? new String[0] : new String[]{argument};
                var second = worker.submit(() -> InstanceGuard.allowLaunch(args));
                Thread.sleep(150);
                assertFalse(second.isDone());
                MemorySegment event = objects.event();
                try {
                    assertFalse(second.get(2, TimeUnit.SECONDS));
                    assertEquals(0, (int) objects.wait.invokeExact(event, 0));
                } finally { objects.close.invoke(event); }
            } finally { objects.close.invoke(pending); }
        }
    }

    private static final class NativeObjects implements AutoCloseable {
        final Arena arena = Arena.ofConfined();
        final MethodHandle createEvent, createMutex, close, wait;
        NativeObjects() throws Throwable {
            assumeTrue(System.getProperty("os.name").startsWith("Windows"));
            assumeFalse(Boolean.parseBoolean(System.getenv("NEXUS_SMOKE")));
            Linker linker = Linker.nativeLinker();
            SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", arena);
            createEvent = linker.downcallHandle(kernel.findOrThrow("CreateEventExW"), InstanceGuard.Desc.CREATE);
            createMutex = linker.downcallHandle(kernel.findOrThrow("CreateMutexExW"), InstanceGuard.Desc.CREATE);
            close = linker.downcallHandle(kernel.findOrThrow("CloseHandle"), InstanceGuard.Desc.HANDLE);
            wait = linker.downcallHandle(kernel.findOrThrow("WaitForSingleObject"), InstanceGuard.Desc.WAIT);
            MethodHandle open = linker.downcallHandle(kernel.findOrThrow("OpenEventW"), InstanceGuard.Desc.OPEN);
            MemorySegment existing = (MemorySegment) open.invokeExact(2, 0, wide(InstanceGuard.GUI_EVENT));
            boolean running = existing.address() != 0;
            if (running) close.invoke(existing);
            assumeFalse(running, "a real Nexus GUI is running");
        }
        MemorySegment event() throws Throwable {
            MemorySegment event = (MemorySegment) createEvent.invokeExact(MemorySegment.NULL,
                    wide(InstanceGuard.GUI_EVENT), 0, 0x00100002);
            assertNotEquals(0, event.address());
            return event;
        }
        MemorySegment wide(String text) {
            MemorySegment buffer = arena.allocate((text.length() + 1L) * 2, 2);
            for (int i = 0; i < text.length(); i++) buffer.set(JAVA_SHORT, i * 2L, (short) text.charAt(i));
            return buffer;
        }
        @Override public void close() { arena.close(); }
    }
}
