package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.support.Threads;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

/**
 * Ejecuta el trabajo COM en un apartamento STA propio (hilo {@code nexus-com}) e invoca los métodos de las interfaces
 * por su vtable. El hilo se apaga tras un reposo breve; si un trabajo excede su plazo, su llamada se queda con el
 * apartamento y los trabajos pendientes continúan en uno nuevo.
 */
@SuppressWarnings("restricted")
public final class Com {
    private static final Marker IT = MarkerManager.getMarker(Com.class.getSimpleName());
    private static final int COINIT_APARTMENTTHREADED = 0x2, COINIT_DISABLE_OLE1DDE = 0x4;
    private static final int CLSCTX_INPROC_SERVER = 0x1, CLSCTX_LOCAL_SERVER = 0x4, E_POINTER = 0x80004003;
    // CoSetProxyBlanket: AUTENTICACION NTLM/KERBEROS POR LLAMADA E IMPERSONACION, LO QUE EXIGEN LOS PROVEEDORES WMI
    private static final int RPC_C_AUTHN_WINNT = 10, RPC_C_AUTHZ_NONE = 0, RPC_C_AUTHN_LEVEL_CALL = 3, RPC_C_IMP_LEVEL_IMPERSONATE = 3;
    private static final int VT_EMPTY = 0, VT_NULL = 1, VT_I2 = 2, VT_I4 = 3, VT_R4 = 4, VT_R8 = 5, VT_BSTR = 8, VT_DISPATCH = 9,
            VT_BOOL = 11, VT_VARIANT = 12, VT_UNKNOWN = 13, VT_I1 = 16, VT_UI1 = 17, VT_UI2 = 18, VT_UI4 = 19, VT_I8 = 20,
            VT_UI8 = 21, VT_INT = 22, VT_UINT = 23, VT_ARRAY = 0x2000;
    private static final long IDLE_MS = 5_000, SLICE_NANOS = 200_000_000L, MAX_ELEMENTS = 1 << 20;

    /** Descriptores FFM puros; leerlos no carga DLL, así que la imagen nativa los registra sin efectos. */
    public static final class Desc {
        // VARIANT x64 (24 BYTES): vt@0, TRES RESERVADOS Y LA UNION DE 16 BYTES @8 (BRECORD ES LA RAMA MAS ANCHA)
        public static final StructLayout VARIANT = MemoryLayout.structLayout(JAVA_SHORT.withName("vt"),
                JAVA_SHORT.withName("reserved1"), JAVA_SHORT.withName("reserved2"), JAVA_SHORT.withName("reserved3"),
                JAVA_LONG.withName("value"), JAVA_LONG.withName("record"));
        // EXPORTACIONES DE ole32/oleaut32
        public static final FunctionDescriptor CO_INIT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor CO_UNINIT = FunctionDescriptor.ofVoid();
        public static final FunctionDescriptor CO_CREATE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor BLANKET = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS,
                JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor SYS_ALLOC = FunctionDescriptor.of(ADDRESS, ADDRESS);
        public static final FunctionDescriptor SYS_FREE = FunctionDescriptor.ofVoid(ADDRESS);
        // FORMAS DE VTABLE NOMBRADAS POR SUS ARGUMENTOS TRAS this (SELF: SOLO this, TAMBIEN VariantClear)
        public static final FunctionDescriptor SELF = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor PTR = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor PTR_PTR = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor INT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor PTR_INT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor INT_PTR = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor SET_VALUE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor VARIANT_NEXT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor OBJECT_NEXT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor PROPERTY_NEXT = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS,
                ADDRESS, ADDRESS);
        public static final FunctionDescriptor PROPERTY_GET = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS,
                ADDRESS, ADDRESS);
        public static final FunctionDescriptor EXEC_QUERY = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT,
                ADDRESS, ADDRESS);
        public static final FunctionDescriptor EXEC_METHOD = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT,
                ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor CONNECT_SERVER = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS,
                ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        // ITaskService, ITaskFolder E IRegisteredTask RECIBEN VARIANT POR VALOR (LA ABI X64 PASA UN PUNTERO A UNA COPIA)
        public static final FunctionDescriptor TASK_CONNECT = FunctionDescriptor.of(JAVA_INT, ADDRESS, VARIANT, VARIANT, VARIANT, VARIANT);
        public static final FunctionDescriptor CREATE_FOLDER = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, VARIANT, ADDRESS);
        public static final FunctionDescriptor REGISTER_TASK = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT,
                VARIANT, VARIANT, JAVA_INT, VARIANT, ADDRESS);
        public static final FunctionDescriptor RUN_TASK = FunctionDescriptor.of(JAVA_INT, ADDRESS, VARIANT, ADDRESS);
        // IWbemServices.GetObject(BSTR, long, IWbemContext*, IWbemClassObject**, IWbemCallResult**)
        public static final FunctionDescriptor GET_OBJECT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        // PutInstance Y DeleteInstance DE IWbemServices Y GetMethod DE IWbemClassObject: (this, ptr, int, ptr, ptr)
        public static final FunctionDescriptor PTR_INT_PTR_PTR = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        // IWbemClassObject.Put(LPCWSTR, long, VARIANT*, CIMTYPE)
        public static final FunctionDescriptor PUT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT);

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle CO_INIT, CO_UNINIT, CO_CREATE, BLANKET, SYS_ALLOC, SYS_FREE, VARIANT_CLEAR;
    private static final Map<FunctionDescriptor, MethodHandle> SLOTS = new ConcurrentHashMap<>();
    private static final Object LOCK = new Object();
    private static Apartment current;

    static {
        MethodHandle init = null, uninit = null, create = null, blanket = null, alloc = null, free = null, clear = null;
        try {
            SymbolLookup ole = SymbolLookup.libraryLookup("ole32.dll", Arena.global());
            SymbolLookup aut = SymbolLookup.libraryLookup("oleaut32.dll", Arena.global());
            init = LINKER.downcallHandle(ole.findOrThrow("CoInitializeEx"), Desc.CO_INIT);
            uninit = LINKER.downcallHandle(ole.findOrThrow("CoUninitialize"), Desc.CO_UNINIT);
            create = LINKER.downcallHandle(ole.findOrThrow("CoCreateInstance"), Desc.CO_CREATE);
            blanket = LINKER.downcallHandle(ole.findOrThrow("CoSetProxyBlanket"), Desc.BLANKET);
            alloc = LINKER.downcallHandle(aut.findOrThrow("SysAllocString"), Desc.SYS_ALLOC);
            free = LINKER.downcallHandle(aut.findOrThrow("SysFreeString"), Desc.SYS_FREE);
            clear = LINKER.downcallHandle(aut.findOrThrow("VariantClear"), Desc.SELF);
            LOGGER.info(IT, "Native COM bound (ole32, oleaut32)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native COM unavailable", t);
        }
        CO_INIT = init;
        CO_UNINIT = uninit;
        CO_CREATE = create;
        BLANKET = blanket;
        SYS_ALLOC = alloc;
        SYS_FREE = free;
        VARIANT_CLEAR = clear;
    }

    private Com() {}

    /** Trabajo COM; el ámbito libera al terminar los objetos y BSTR que registró. */
    @FunctionalInterface
    public interface Work<T> {
        /** Ejecuta el trabajo dentro del ámbito dado. */
        T run(Scope scope) throws IOException;
    }

    /** Fallo HRESULT de una llamada COM; conserva el código para distinguir casos como "no existe". */
    public static final class ComException extends IOException {
        private final int code;

        ComException(String what, int code) {
            super(what + " falló (0x" + String.format("%08X", code) + ")");
            this.code = code;
        }

        /** Devuelve el código HRESULT del fallo. */
        public int code() {
            return code;
        }
    }

    /**
     * Ejecuta el trabajo en el apartamento y espera su resultado; el plazo {@code timeoutMs} corre desde que el trabajo
     * empieza, así que esperar turno en la cola nunca lo agota.
     */
    public static <T> T run(long timeoutMs, Work<T> work) throws IOException {
        return submit(timeoutMs, work, false);
    }

    /**
     * Ejecuta un trabajo largo (una acción que espera segundos a Windows) en un apartamento STA propio que termina con él,
     * así nunca retiene la cola compartida de {@code nexus-com}. Mismo plazo y mismo abandono que {@link #run}.
     */
    public static <T> T isolated(long timeoutMs, Work<T> work) throws IOException {
        return submit(timeoutMs, work, true);
    }

    // ENCOLA EN EL APARTAMENTO COMPARTIDO O EN UNO PROPIO DE UN SOLO TRABAJO Y ESPERA CON EL PLAZO DESDE QUE EMPIEZA
    private static <T> T submit(long timeoutMs, Work<T> work, boolean isolated) throws IOException {
        if (CO_CREATE == null) throw new IOException("COM no está disponible en este sistema.");
        if (Apartment.INSIDE.get()) return execute(work);
        Job<T> job = new Job<>(work, TimeUnit.MILLISECONDS.toNanos(timeoutMs));
        if (isolated) {
            job.home = new Apartment("nexus-com-isolated", true);
            job.home.queue.add(job);
        } else synchronized (LOCK) {
            if (current == null) current = new Apartment("nexus-com", false);
            job.home = current;
            current.queue.add(job);
        }
        try {
            while (true) {
                long now = System.nanoTime(), started = job.started;
                if (job.overdue(now)) {
                    // ESTE TRABAJO SIGUE EN CURSO Y RETIENE SU HILO: EL RESTO DE LA COLA PASA A OTRO APARTAMENTO
                    if (!isolated) abandon(job.home);
                    LOGGER.warn(IT, "COM work exceeded {} ms after starting", timeoutMs);
                    throw new IOException("Windows no respondió a tiempo.");
                }
                Job<?> ahead = job.home.running;
                if (!isolated && started == 0 && ahead != null && ahead.overdue(now)) abandon(job.home);
                long wait = started == 0 ? SLICE_NANOS : Math.min(SLICE_NANOS, job.timeout - (now - started));
                try {
                    return job.get(Math.max(1, wait), TimeUnit.NANOSECONDS);
                } catch (TimeoutException e) {
                    // SIGUE ESPERANDO: EN COLA NO HAY PLAZO Y EN CURSO SE REVISA AL PRINCIPIO DEL CICLO
                }
            }
        } catch (InterruptedException e) {
            job.cancel(false);
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("Consulta cancelada.");
        } catch (ExecutionException e) {
            switch (e.getCause()) {
                case IOException io -> throw io;
                case RuntimeException runtime -> throw runtime;
                case Error error -> throw error;
                default -> throw new IOException(e.getCause());
            }
        }
    }

    // UN APARTAMENTO CON UNA LLAMADA COLGADA SE DEJA TERMINARLA SOLO; LOS TRABAJOS QUE NO EMPEZARON PASAN A UNO NUEVO
    private static void abandon(Apartment stuck) {
        synchronized (LOCK) {
            if (current == stuck || current == null) current = new Apartment("nexus-com", false);
            List<Job<?>> waiting = new ArrayList<>();
            stuck.queue.drainTo(waiting);
            for (Job<?> job: waiting) {
                job.home = current;
                current.queue.add(job);
            }
        }
    }

    /** Invoca el método {@code slot} de la vtable de {@code self} y devuelve su HRESULT (E_POINTER si self es nulo). */
    public static int call(MemorySegment self, int slot, FunctionDescriptor shape, Object... args) {
        if (self == null || self.address() == 0) return E_POINTER;
        // *self ES LA VTABLE Y CADA ENTRADA OCUPA UN PUNTERO
        MemorySegment function = self.reinterpret(ADDRESS.byteSize()).get(ADDRESS, 0)
                .reinterpret(ADDRESS.byteSize() * (slot + 1)).getAtIndex(ADDRESS, slot);
        Object[] arguments = new Object[args.length + 2];
        arguments[0] = function;
        arguments[1] = self;
        System.arraycopy(args, 0, arguments, 2, args.length);
        try {
            return (int) SLOTS.computeIfAbsent(shape, d -> LINKER.downcallHandle(d)).invokeWithArguments(arguments);
        } catch (Throwable failure) {
            throw new IllegalStateException("COM vtable slot " + slot + " failed", failure);
        }
    }

    /** Convierte un HRESULT de error en {@link ComException}; los códigos de éxito (S_OK, S_FALSE…) pasan. */
    public static void check(int hr, String what) throws ComException {
        if (hr < 0) throw new ComException(what, hr);
    }

    /** Libera una referencia COM; ignora punteros nulos. */
    public static void release(MemorySegment object) {
        if (object != null && object.address() != 0) call(object, 2, Desc.SELF);
    }

    /** Libera un BSTR recibido de Windows. */
    public static void free(MemorySegment bstr) {
        try {
            SYS_FREE.invokeExact(bstr);
        } catch (Throwable t) {
            throw new IllegalStateException("SysFreeString failed", t);
        }
    }

    /** Libera el contenido de un VARIANT de salida y lo deja en VT_EMPTY. */
    public static void clear(MemorySegment variant) {
        try {
            int ignored = (int) VARIANT_CLEAR.invokeExact(variant);
        } catch (Throwable t) {
            throw new IllegalStateException("VariantClear failed", t);
        }
    }

    /** Aplica autenticación por llamada e impersonación a un proxy COM fuera de proceso. */
    public static int secure(MemorySegment proxy) {
        try {
            return (int) BLANKET.invokeExact(proxy, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, MemorySegment.NULL,
                    RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, MemorySegment.NULL, 0);
        } catch (Throwable t) {
            throw new IllegalStateException("CoSetProxyBlanket failed", t);
        }
    }

    /** Texto de un BSTR; un BSTR nulo es la cadena vacía. */
    public static String string(MemorySegment bstr) {
        if (bstr == null || bstr.address() == 0) return "";
        // LOS 4 BYTES PREVIOS AL PUNTERO GUARDAN LA LONGITUD EN BYTES, SIN EL NUL FINAL
        int bytes = MemorySegment.ofAddress(bstr.address() - 4).reinterpret(4).get(JAVA_INT_UNALIGNED, 0);
        if (bytes < 0 || bytes > 1 << 24) throw new IllegalArgumentException("Invalid BSTR length " + bytes);
        char[] chars = new char[bytes / 2];
        MemorySegment.copy(bstr.reinterpret(bytes), JAVA_CHAR_UNALIGNED, 0, chars, 0, chars.length);
        return new String(chars);
    }

    /**
     * Valor Java de un VARIANT: enteros como Long (VT_UI8 grande como BigInteger), reales como Double, arreglos como List.
     * Los punteros VT_UNKNOWN/VT_DISPATCH siguen perteneciendo al VARIANT hasta {@link #clear}.
     */
    public static Object read(MemorySegment variant) {
        int vt = variant.get(JAVA_SHORT, 0) & 0xFFFF;
        if ((vt & VT_ARRAY) == 0) return scalar(variant, 8, vt);
        // SAFEARRAY x64: cDims@0, cbElements@4, pvData@16, rgsabound[0].cElements@24; WMI SOLO USA UNA DIMENSION
        MemorySegment array = variant.get(ADDRESS, 8).reinterpret(32);
        if (array.address() == 0) return null;
        if ((array.get(JAVA_SHORT, 0) & 0xFFFF) != 1) throw new IllegalArgumentException("Multidimensional SAFEARRAY");
        int size = array.get(JAVA_INT, 4);
        long count = Integer.toUnsignedLong(array.get(JAVA_INT, 24));
        if (count > MAX_ELEMENTS) throw new IllegalArgumentException("SAFEARRAY too large: " + count);
        MemorySegment data = array.get(ADDRESS, 16).reinterpret(count * size);
        List<Object> items = new ArrayList<>((int) count);
        for (long i = 0; i < count; i++) items.add(scalar(data, i * size, vt & ~VT_ARRAY));
        return items;
    }

    private static Object scalar(MemorySegment seg, long off, int vt) {
        return switch (vt) {
            case VT_EMPTY, VT_NULL -> null;
            case VT_I1 -> (long) seg.get(JAVA_BYTE, off);
            case VT_UI1 -> (long) (seg.get(JAVA_BYTE, off) & 0xFF);
            case VT_I2 -> (long) seg.get(JAVA_SHORT_UNALIGNED, off);
            case VT_UI2 -> (long) (seg.get(JAVA_SHORT_UNALIGNED, off) & 0xFFFF);
            case VT_I4, VT_INT -> (long) seg.get(JAVA_INT_UNALIGNED, off);
            case VT_UI4, VT_UINT -> Integer.toUnsignedLong(seg.get(JAVA_INT_UNALIGNED, off));
            case VT_I8 -> seg.get(JAVA_LONG_UNALIGNED, off);
            case VT_UI8 -> {
                long value = seg.get(JAVA_LONG_UNALIGNED, off);
                yield value >= 0 ? (Object) value : new BigInteger(Long.toUnsignedString(value));
            }
            case VT_R4 -> (double) seg.get(JAVA_FLOAT_UNALIGNED, off);
            case VT_R8 -> seg.get(JAVA_DOUBLE_UNALIGNED, off);
            case VT_BOOL -> seg.get(JAVA_SHORT_UNALIGNED, off) != 0;
            case VT_BSTR -> string(seg.get(ADDRESS_UNALIGNED, off));
            case VT_UNKNOWN, VT_DISPATCH -> seg.get(ADDRESS_UNALIGNED, off);
            // ELEMENTO DE UN SAFEARRAY DE VARIANT
            case VT_VARIANT -> read(seg.asSlice(off, Desc.VARIANT.byteSize()));
            default -> throw new IllegalArgumentException("Unsupported VARIANT type " + vt);
        };
    }

    private static <T> T execute(Work<T> work) throws IOException {
        try (Scope scope = new Scope()) {
            return work.run(scope);
        }
    }

    /** Ámbito de un trabajo COM: memoria confinada al apartamento y referencias que se liberan al cerrar. */
    public static final class Scope implements AutoCloseable {
        private final Arena arena = Arena.ofConfined();
        private final List<MemorySegment> objects = new ArrayList<>(), strings = new ArrayList<>();

        /** Memoria del ámbito; las reservas llegan a cero. */
        public Arena arena() {
            return arena;
        }

        /** BSTR de entrada que se libera al cerrar el ámbito. */
        public MemorySegment bstr(String text) {
            MemorySegment value;
            try {
                value = (MemorySegment) SYS_ALLOC.invokeExact(WinTools.wide(arena, text));
            } catch (Throwable t) {
                throw new IllegalStateException("SysAllocString failed", t);
            }
            if (value.address() == 0) throw new OutOfMemoryError("SysAllocString");
            strings.add(value);
            return value;
        }

        /** VARIANT vacío (VT_EMPTY), el valor de los parámetros opcionales omitidos. */
        public MemorySegment variant() {
            return arena.allocate(Desc.VARIANT);
        }

        /** VARIANT booleano (VT_BOOL). */
        public MemorySegment variant(boolean value) {
            MemorySegment variant = variant();
            variant.set(JAVA_SHORT, 0, (short) VT_BOOL);
            variant.set(JAVA_SHORT, 8, value ? (short) -1 : 0);
            return variant;
        }

        /** VARIANT de texto (VT_BSTR); la cadena se libera al cerrar el ámbito. */
        public MemorySegment variant(String text) {
            MemorySegment variant = variant();
            variant.set(JAVA_SHORT, 0, (short) VT_BSTR);
            variant.set(ADDRESS, 8, bstr(text));
            return variant;
        }

        /** VARIANT de 32 bits (VT_I4), la forma con que WMI recibe uint16, uint32 y sint32. */
        public MemorySegment variant(int value) {
            MemorySegment variant = variant();
            variant.set(JAVA_SHORT, 0, (short) VT_I4);
            variant.set(JAVA_INT, 8, value);
            return variant;
        }

        /** VARIANT de 16 bits (VT_I2) para sint8, sint16 y char16. */
        public MemorySegment variant(short value) {
            MemorySegment variant = variant();
            variant.set(JAVA_SHORT, 0, (short) VT_I2);
            variant.set(JAVA_SHORT, 8, value);
            return variant;
        }

        /** VARIANT de un byte sin signo (VT_UI1) para uint8. */
        public MemorySegment variant(byte value) {
            MemorySegment variant = variant();
            variant.set(JAVA_SHORT, 0, (short) VT_UI1);
            variant.set(JAVA_BYTE, 8, value);
            return variant;
        }

        /** Crea un objeto COM local y devuelve la interfaz pedida. */
        public MemorySegment create(String clsid, String iid) throws ComException {
            MemorySegment out = arena.allocate(ADDRESS);
            int hr;
            try {
                hr = (int) CO_CREATE.invokeExact(WinTools.guid(arena, clsid), MemorySegment.NULL,
                        CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER, WinTools.guid(arena, iid), out);
            } catch (Throwable t) {
                throw new IllegalStateException("CoCreateInstance failed", t);
            }
            check(hr, "CoCreateInstance " + clsid);
            return track(out.get(ADDRESS, 0));
        }

        /** Obtiene otra interfaz del mismo objeto (QueryInterface). */
        public MemorySegment query(MemorySegment unknown, String iid) throws ComException {
            return object(unknown, 0, Desc.PTR_PTR, "QueryInterface " + iid, WinTools.guid(arena, iid));
        }

        /** Invoca un método cuyo último parámetro recibe una interfaz; la referencia queda a cargo del ámbito. */
        public MemorySegment object(MemorySegment self, int slot, FunctionDescriptor shape, String what, Object... args)
                throws ComException {
            MemorySegment out = arena.allocate(ADDRESS);
            Object[] arguments = Arrays.copyOf(args, args.length + 1);
            arguments[args.length] = out;
            check(call(self, slot, shape, arguments), what);
            MemorySegment value = out.get(ADDRESS, 0);
            if (value.address() == 0) throw new ComException(what, E_POINTER);
            return track(value);
        }

        /** Propiedad entera de un getter COM (DWORD, LONG, enumeración o VARIANT_BOOL). */
        public int number(MemorySegment self, int slot, String what) throws ComException {
            // 8 BYTES A CERO: UN VARIANT_BOOL SOLO ESCRIBE 2 Y EL RESTO NO ENSUCIA LA LECTURA
            MemorySegment out = arena.allocate(JAVA_LONG);
            check(call(self, slot, Desc.PTR, out), what);
            return out.get(JAVA_INT, 0);
        }

        /** Propiedad BSTR de un getter COM; la cadena de Windows se libera tras copiarla. */
        public String text(MemorySegment self, int slot, String what) throws ComException {
            MemorySegment out = arena.allocate(ADDRESS);
            check(call(self, slot, Desc.PTR, out), what);
            MemorySegment value = out.get(ADDRESS, 0);
            try {
                return string(value);
            } finally {
                free(value);
            }
        }

        /** Registra una referencia para liberarla al cerrar el ámbito. */
        public MemorySegment track(MemorySegment object) {
            objects.add(object);
            return object;
        }

        @Override
        public void close() {
            try {
                for (int i = objects.size() - 1; i >= 0; i--) release(objects.get(i));
                for (MemorySegment value: strings) free(value);
            } finally {
                arena.close();
            }
        }
    }

    // TRABAJO ENCOLADO: started ES 0 MIENTRAS ESPERA TURNO Y home ES EL APARTAMENTO QUE LO ATENDERA
    private static final class Job<T> extends FutureTask<T> {
        final long timeout;
        volatile long started;
        volatile Apartment home;

        Job(Work<T> work, long timeout) {
            super(() -> execute(work));
            this.timeout = timeout;
        }

        @Override
        public void run() {
            started = System.nanoTime();
            super.run();
        }

        boolean overdue(long now) {
            long start = started;
            return start != 0 && !isDone() && now - start > timeout;
        }
    }

    // HILO DEDICADO DEL APARTAMENTO STA: COM EXIGE USAR CADA OBJETO DESDE EL HILO QUE LO CREO. INICIALIZA COM UNA VEZ,
    // ATIENDE LA COLA Y TERMINA TRAS IDLE_MS SIN TRABAJO. UNO single TERMINA EN CUANTO ACABA SU UNICO TRABAJO
    private static final class Apartment implements Runnable {
        private static final ThreadLocal<Boolean> INSIDE = ThreadLocal.withInitial(() -> false);
        private final BlockingQueue<Job<?>> queue = new LinkedBlockingQueue<>();
        private final boolean single;
        private volatile Job<?> running;

        Apartment(String role, boolean single) {
            this.single = single;
            Threads.start(role, this);
        }

        @Override
        public void run() {
            INSIDE.set(true);
            int hr;
            try {
                hr = (int) CO_INIT.invokeExact(MemorySegment.NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
            } catch (Throwable t) {
                hr = -1;
            }
            if (hr < 0) LOGGER.warn(IT, "CoInitializeEx failed (0x{})", Integer.toHexString(hr));
            try {
                while (true) {
                    Job<?> task;
                    try {
                        task = queue.poll(IDLE_MS, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException e) {
                        continue;
                    }
                    if (task != null) {
                        running = task;
                        task.run();
                        running = null;
                        if (single) return;
                        continue;
                    }
                    // LA COLA SE REVISA BAJO EL MISMO CANDADO CON QUE run() ENCOLA: NINGUN TRABAJO QUEDA HUERFANO
                    synchronized (LOCK) {
                        if (!queue.isEmpty()) continue;
                        if (current == this) current = null;
                    }
                    return;
                }
            } finally {
                if (hr >= 0) {
                    try {
                        CO_UNINIT.invokeExact();
                    } catch (Throwable t) {
                        LOGGER.debug(IT, "CoUninitialize failed", t);
                    }
                }
            }
        }
    }
}
