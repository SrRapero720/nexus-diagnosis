package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.HotspotState;
import mx.nexus.diagnosis.support.Text;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.List;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

/** Punto de acceso móvil de Windows con NetworkOperatorTetheringManager de WinRT sobre COM: estado, clientes, SSID, encendido, apagado y configuración. */
@SuppressWarnings("restricted")
public final class Hotspot {
    private static final Marker IT = MarkerManager.getMarker(Hotspot.class.getSimpleName());
    private static final String CLASS_INFORMATION = "Windows.Networking.Connectivity.NetworkInformation",
            CLASS_TETHERING = "Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager";
    // IIDS DE MIDL_INTERFACE EN LAS CABECERAS winrt DEL SDK 10.0.26100
    private static final String IID_INFORMATION_STATICS = "5074f851-950d-4165-9c15-365619481eea",
            IID_TETHERING_STATICS2 = "5b235412-35f0-49e7-9b08-16d278fbaa42", IID_ASYNC_INFO = "00000036-0000-0000-c000-000000000046";
    // SLOTS = offsetof EN LOS Vtbl DE C / 8 (IInspectable OCUPA 0 A 5)
    private static final int INFORMATION_INTERNET_PROFILE = 7, STATICS2_CAPABILITY = 6, STATICS2_CREATE = 7;
    private static final int MANAGER_MAX_CLIENTS = 6, MANAGER_CLIENTS = 7, MANAGER_STATE = 8, MANAGER_CONFIGURATION = 9,
            MANAGER_CONFIGURE = 10, MANAGER_START = 11, MANAGER_STOP = 12;
    private static final int CONFIG_GET_SSID = 6, CONFIG_PUT_SSID = 7, CONFIG_PUT_PASSPHRASE = 9, RESULT_STATUS = 6, RESULT_MESSAGE = 7;
    private static final int ASYNC_STATUS = 7, ASYNC_ERROR = 8, ASYNC_CANCEL = 9, ASYNC_CLOSE = 10, ASYNC_RESULTS = 8;
    // AsyncStatus: Started 0, Completed 1, Canceled 2, Error 3
    private static final int ASYNC_STARTED = 0, ASYNC_COMPLETED = 1, ASYNC_CANCELED = 2;
    /** TetheringOperationStatus que significan éxito: Success y AlreadyOn. */
    public static final int SUCCESS = 0, ALREADY_ON = 9;
    // EL TRABAJO COM CUBRE LA ACTIVACION MAS LA ESPERA DE LA OPERACION
    private static final long TIMEOUT_MS = 45_000, OPERATION_MS = 30_000;
    private static final int POLL_MS = 100;

    /** Descriptores FFM puros. Leerlos no carga DLL. */
    public static final class Desc {
        // WindowsCreateString(PCNZWCH, UINT32, HSTRING*), WindowsDeleteString(HSTRING) TAMBIEN CloseHandle,
        // WindowsGetStringRawBuffer(HSTRING, UINT32*) Y RoGetActivationFactory(HSTRING, REFIID, void**)
        public static final FunctionDescriptor CREATE_STRING = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor DELETE_STRING = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor RAW_BUFFER = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FACTORY = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        // CoWaitForMultipleHandles(DWORD, DWORD, ULONG, LPHANDLE, LPDWORD) Y CreateEventW(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR)
        public static final FunctionDescriptor WAIT = FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor EVENT = FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS);

        private Desc() {}
    }

    /** Resultado de encender o apagar: TetheringOperationStatus y el mensaje adicional de Windows. */
    public record Outcome(int status, String message) {
        /** Verdadero si Windows confirmó la operación o el punto de acceso ya estaba encendido. */
        public boolean ok() {
            return this.status == SUCCESS || this.status == ALREADY_ON;
        }
    }

    private static final MethodHandle CREATE_STRING, DELETE_STRING, RAW_BUFFER, FACTORY, WAIT, EVENT, CLOSE_HANDLE;

    static {
        Linker linker = Linker.nativeLinker();
        MethodHandle create = null, delete = null, raw = null, factory = null, wait = null, event = null, close = null;
        try {
            SymbolLookup combase = SymbolLookup.libraryLookup("combase.dll", Arena.global());
            SymbolLookup k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            create = linker.downcallHandle(combase.findOrThrow("WindowsCreateString"), Desc.CREATE_STRING);
            delete = linker.downcallHandle(combase.findOrThrow("WindowsDeleteString"), Desc.DELETE_STRING);
            raw = linker.downcallHandle(combase.findOrThrow("WindowsGetStringRawBuffer"), Desc.RAW_BUFFER);
            factory = linker.downcallHandle(combase.findOrThrow("RoGetActivationFactory"), Desc.FACTORY);
            wait = linker.downcallHandle(combase.findOrThrow("CoWaitForMultipleHandles"), Desc.WAIT);
            event = linker.downcallHandle(k32.findOrThrow("CreateEventW"), Desc.EVENT);
            close = linker.downcallHandle(k32.findOrThrow("CloseHandle"), Desc.DELETE_STRING);
            LOGGER.info(IT, "Native WinRT activation bound (combase)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native WinRT activation unavailable", t);
        }
        CREATE_STRING = create;
        DELETE_STRING = delete;
        RAW_BUFFER = raw;
        FACTORY = factory;
        WAIT = wait;
        EVENT = event;
        CLOSE_HANDLE = close;
    }

    private Hotspot() {}

    /** Indica si la activación WinRT de combase quedó enlazada. */
    public static boolean available() {
        return FACTORY != null && CLOSE_HANDLE != null;
    }

    /** Estado del punto de acceso: disponibilidad, estado, clientes, máximo y SSID. Sin disponibilidad explica el motivo. */
    public static HotspotState state() throws IOException {
        if (!available()) throw new IOException("WinRT no está disponible en este sistema.");
        return Com.run(TIMEOUT_MS, scope -> {
            try (Strings strings = new Strings()) {
                MemorySegment manager;
                try {
                    manager = manager(scope, strings);
                } catch (IOException e) {
                    return new HotspotState(false, HotspotState.Status.UNKNOWN, 0, 0, "", e.getMessage());
                }
                int max = scope.number(manager, MANAGER_MAX_CLIENTS, "get_MaxClientCount");
                int clients = scope.number(manager, MANAGER_CLIENTS, "get_ClientCount");
                int status = scope.number(manager, MANAGER_STATE, "get_TetheringOperationalState");
                MemorySegment configuration = scope.object(manager, MANAGER_CONFIGURATION, Com.Desc.PTR, "GetCurrentAccessPointConfiguration");
                return new HotspotState(true, HotspotState.status(status), clients, max,
                        Text.identifier(strings.read(configuration, CONFIG_GET_SSID), 32), "");
            }
        });
    }

    /** Enciende el punto de acceso y espera la confirmación de Windows. */
    public static Outcome start() throws IOException {
        return toggle(MANAGER_START, "StartTetheringAsync");
    }

    /** Apaga el punto de acceso y espera la confirmación de Windows. */
    public static Outcome stop() throws IOException {
        return toggle(MANAGER_STOP, "StopTetheringAsync");
    }

    /** Cambia el SSID y la contraseña del punto de acceso (un null conserva el valor actual) y espera a que Windows los guarde. */
    public static void configure(String ssid, String passphrase) throws IOException {
        if (!available()) throw new IOException("WinRT no está disponible en este sistema.");
        Com.isolated(TIMEOUT_MS, scope -> {
            try (Strings strings = new Strings()) {
                MemorySegment manager = manager(scope, strings);
                MemorySegment configuration = scope.object(manager, MANAGER_CONFIGURATION, Com.Desc.PTR, "GetCurrentAccessPointConfiguration");
                if (ssid != null)
                    Com.check(Com.call(configuration, CONFIG_PUT_SSID, Com.Desc.PTR, strings.create(scope.arena(), ssid)), "put_Ssid");
                if (passphrase != null)
                    Com.check(Com.call(configuration, CONFIG_PUT_PASSPHRASE, Com.Desc.PTR, strings.create(scope.arena(), passphrase)),
                            "put_Passphrase");
                MemorySegment action = scope.object(manager, MANAGER_CONFIGURE, Com.Desc.PTR_PTR, "ConfigureAccessPointAsync", configuration);
                await(scope, action, true);
                return null;
            }
        });
    }

    private static Outcome toggle(int slot, String what) throws IOException {
        if (!available()) throw new IOException("WinRT no está disponible en este sistema.");
        return Com.isolated(TIMEOUT_MS, scope -> {
            try (Strings strings = new Strings()) {
                MemorySegment manager = manager(scope, strings);
                MemorySegment result = await(scope, scope.object(manager, slot, Com.Desc.PTR, what), false);
                return new Outcome(scope.number(result, RESULT_STATUS, "get_Status"), strings.read(result, RESULT_MESSAGE));
            }
        });
    }

    // ADMINISTRADOR DE ANCLAJE SOBRE EL PERFIL CON INTERNET. LANZA CON EL MOTIVO SI WINDOWS NO PERMITE EL PUNTO DE ACCESO
    private static MemorySegment manager(Com.Scope scope, Strings strings) throws IOException {
        MemorySegment information = factory(scope, strings, CLASS_INFORMATION, IID_INFORMATION_STATICS);
        MemorySegment out = scope.arena().allocate(ADDRESS);
        Com.check(Com.call(information, INFORMATION_INTERNET_PROFILE, Com.Desc.PTR, out), "GetInternetConnectionProfile");
        // SIN PERFIL CON INTERNET WINDOWS DEVUELVE S_OK Y UN PUNTERO NULO
        if (out.get(ADDRESS, 0).address() == 0)
            throw new IOException("Sin conexión a Internet: el punto de acceso móvil necesita una conexión de origen.");
        MemorySegment profile = scope.track(out.get(ADDRESS, 0));
        MemorySegment statics = factory(scope, strings, CLASS_TETHERING, IID_TETHERING_STATICS2);
        MemorySegment capability = scope.arena().allocate(JAVA_LONG);
        Com.check(Com.call(statics, STATICS2_CAPABILITY, Com.Desc.PTR_PTR, profile, capability), "GetTetheringCapabilityFromConnectionProfile");
        int code = capability.get(JAVA_INT, 0);
        if (code != 0) throw new IOException(capability(code));
        return scope.object(statics, STATICS2_CREATE, Com.Desc.PTR_PTR, "CreateFromConnectionProfile", profile);
    }

    private static MemorySegment factory(Com.Scope scope, Strings strings, String runtimeClass, String iid) throws IOException {
        MemorySegment out = scope.arena().allocate(ADDRESS);
        int hr;
        try {
            hr = (int) FACTORY.invokeExact(strings.create(scope.arena(), runtimeClass), WinTools.guid(scope.arena(), iid), out);
        } catch (Throwable t) {
            throw new IllegalStateException("RoGetActivationFactory failed", t);
        }
        Com.check(hr, "RoGetActivationFactory " + runtimeClass);
        return scope.track(out.get(ADDRESS, 0));
    }

    // ESPERA LA OPERACION CONSULTANDO IAsyncInfo. CoWaitForMultipleHandles BOMBEA EL STA ENTRE CONSULTAS PARA QUE NINGUNA
    // LLAMADA DE VUELTA SE BLOQUEE. DEVUELVE EL RESULTADO DE IAsyncOperation O null PARA IAsyncAction
    private static MemorySegment await(Com.Scope scope, MemorySegment operation, boolean action) throws IOException {
        MemorySegment info = scope.query(operation, IID_ASYNC_INFO);
        MemorySegment handles = scope.arena().allocate(ADDRESS), index = scope.arena().allocate(JAVA_INT);
        MemorySegment event;
        try {
            event = (MemorySegment) EVENT.invokeExact(MemorySegment.NULL, 1, 0, MemorySegment.NULL);
        } catch (Throwable t) {
            throw new IllegalStateException("CreateEventW failed", t);
        }
        if (event.address() == 0) throw new IOException("Windows no pudo crear el evento de espera.");
        handles.set(ADDRESS, 0, event);
        long deadline = System.nanoTime() + OPERATION_MS * 1_000_000;
        try {
            while (true) {
                int status = scope.number(info, ASYNC_STATUS, "IAsyncInfo.get_Status");
                if (status == ASYNC_COMPLETED) {
                    if (!action) return scope.object(operation, ASYNC_RESULTS, Com.Desc.PTR, "IAsyncOperation.GetResults");
                    Com.check(Com.call(operation, ASYNC_RESULTS, Com.Desc.SELF), "IAsyncAction.GetResults");
                    return null;
                }
                if (status == ASYNC_CANCELED) throw new IOException("Windows canceló la operación del punto de acceso.");
                if (status != ASYNC_STARTED) {
                    int error = scope.number(info, ASYNC_ERROR, "IAsyncInfo.get_ErrorCode");
                    throw new Win32Exception("IAsyncInfo", error);
                }
                if (System.nanoTime() > deadline) {
                    Com.call(info, ASYNC_CANCEL, Com.Desc.SELF);
                    throw new IOException("Windows no completó la operación del punto de acceso a tiempo.");
                }
                // RPC_S_CALLPENDING AL VENCER: EL EVENTO NUNCA SE SEÑALA, SOLO MARCA EL RITMO DE LA CONSULTA
                int ignored = (int) WAIT.invokeExact(0, POLL_MS, 1, handles, index);
            }
        } catch (IOException | RuntimeException e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("CoWaitForMultipleHandles failed", t);
        } finally {
            Com.call(info, ASYNC_CLOSE, Com.Desc.SELF);
            try {
                int ignored = (int) CLOSE_HANDLE.invokeExact(event);
            } catch (Throwable t) {
                LOGGER.debug(IT, "CloseHandle failed", t);
            }
        }
    }

    // TetheringCapability DISTINTA DE Enabled, EN PALABRAS DEL USUARIO
    private static String capability(int code) {
        return switch (code) {
            case 1 -> "Una directiva de grupo deshabilita el punto de acceso móvil.";
            case 2 -> "El adaptador Wi-Fi no admite el punto de acceso móvil.";
            case 3 -> "El operador de la conexión no permite compartirla.";
            case 4 -> "Esta edición de Windows no incluye el punto de acceso móvil.";
            case 5 -> "Falta la aplicación del operador que exige el punto de acceso.";
            case 7 -> "El sistema no tiene la capacidad de punto de acceso móvil.";
            default -> "Windows deshabilitó el punto de acceso móvil por una causa desconocida.";
        };
    }

    // HSTRING CREADAS O RECIBIDAS EN UN TRABAJO. TODAS SE BORRAN AL CERRAR
    private static final class Strings implements AutoCloseable {
        private final List<MemorySegment> owned = new ArrayList<>();

        // HSTRING DE ENTRADA. EL BUFER ANCHO SE BORRA TRAS COPIARSE PORQUE PUEDE SER UNA CONTRASEÑA
        MemorySegment create(Arena arena, String text) {
            MemorySegment wide = WinTools.wide(arena, text), out = arena.allocate(ADDRESS);
            try {
                Com.check((int) CREATE_STRING.invokeExact(wide, text.length(), out), "WindowsCreateString");
            } catch (Com.ComException e) {
                throw new IllegalStateException(e.getMessage(), e);
            } catch (Throwable t) {
                throw new IllegalStateException("WindowsCreateString failed", t);
            } finally {
                wide.fill((byte) 0);
            }
            MemorySegment value = out.get(ADDRESS, 0);
            if (value.address() != 0) this.owned.add(value);
            return value;
        }

        // TEXTO DE UN GETTER HSTRING. LA HSTRING NULA ES LA CADENA VACIA
        String read(MemorySegment self, int slot) throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment out = arena.allocate(ADDRESS), length = arena.allocate(JAVA_INT);
                Com.check(Com.call(self, slot, Com.Desc.PTR, out), "HSTRING getter " + slot);
                MemorySegment value = out.get(ADDRESS, 0);
                if (value.address() == 0) return "";
                this.owned.add(value);
                MemorySegment raw = (MemorySegment) RAW_BUFFER.invokeExact(value, length);
                int chars = length.get(JAVA_INT, 0);
                if (chars < 0 || chars > 4096) throw new IOException("Windows devolvió una cadena inválida.");
                char[] text = new char[chars];
                MemorySegment.copy(raw.reinterpret(chars * 2L), JAVA_CHAR_UNALIGNED, 0, text, 0, chars);
                return new String(text);
            } catch (IOException | RuntimeException e) {
                throw e;
            } catch (Throwable t) {
                throw new IllegalStateException("WindowsGetStringRawBuffer failed", t);
            }
        }

        @Override
        public void close() {
            for (MemorySegment value: this.owned)
                try {
                    int ignored = (int) DELETE_STRING.invokeExact(value);
                } catch (Throwable t) {
                    LOGGER.debug(IT, "WindowsDeleteString failed", t);
                }
        }
    }
}
