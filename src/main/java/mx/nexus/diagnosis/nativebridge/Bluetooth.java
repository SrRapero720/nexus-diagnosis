package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.data.BluetoothPan;
import mx.nexus.diagnosis.support.Text;
import mx.nexus.diagnosis.support.Threads;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;

/** Dispositivos Bluetooth emparejados y su servicio de punto de acceso de red (NAP) con BluetoothApis, Windows decide levantar el enlace PAN. */
@SuppressWarnings("restricted")
public final class Bluetooth {
    private static final Marker IT = MarkerManager.getMarker(Bluetooth.class.getSimpleName());
    // BLUETOOTH_DEVICE_INFO x64 (560): dwSize@0, Address@8, ulClassofDevice@16, fConnected@20, fRemembered@24,
    // fAuthenticated@28, stLastSeen@32, stLastUsed@48, szName[248]@64
    static final long DEVICE_INFO_SIZE = 560, OFF_DI_ADDRESS = 8, OFF_DI_CONNECTED = 20, OFF_DI_REMEMBERED = 24,
            OFF_DI_AUTHENTICATED = 28, OFF_DI_NAME = 64;
    // BLUETOOTH_DEVICE_SEARCH_PARAMS x64 (40): dwSize@0, fReturnAuthenticated@4, fReturnRemembered@8, fReturnUnknown@12,
    // fReturnConnected@16, fIssueInquiry@20, cTimeoutMultiplier@24, hRadio@32. BLUETOOTH_FIND_RADIO_PARAMS: dwSize (4)
    static final long SEARCH_SIZE = 40, OFF_S_AUTHENTICATED = 4, OFF_S_REMEMBERED = 8, OFF_S_CONNECTED = 16, RADIO_PARAMS_SIZE = 4;
    private static final int NAME_CHARS = 248, SERVICE_DISABLE = 0, SERVICE_ENABLE = 1, MAX_SERVICES = 64, MAX_DEVICES = 256;
    private static final int ERROR_NO_MORE_ITEMS = 259, ERROR_NOT_FOUND = 1168, ERROR_TIMEOUT = 1460;
    private static final long SERVICE_TIMEOUT_MS = 30_000;
    /** UUID del servicio NAP (NAPServiceClass_UUID de bthdef.h, 0x1116 sobre la base de Bluetooth SIG). */
    public static final String NAP = "{00001116-0000-1000-8000-00805F9B34FB}";
    // CACHE SDP DE BTHPORT POR DISPOSITIVO: UN REG_BINARY POR REGISTRO DE SERVICIO REMOTO
    private static final String DEVICES = "SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices\\";
    // SDP: ATRIBUTO ServiceClassIDList, TIPOS DE ELEMENTO Y EL SUFIJO DE LA UUID BASE 0000xxxx-0000-1000-8000-00805F9B34FB
    private static final int SERVICE_CLASS_LIST = 0x0001, NAP_UUID16 = 0x1116, TYPE_UINT = 1, TYPE_UUID = 3, TYPE_SEQUENCE = 6;
    private static final byte[] BASE_SUFFIX = HexFormat.of().parseHex("000010008000" + "00805F9B34FB");

    /** Descriptores FFM puros. Leerlos no carga DLL. */
    public static final class Desc {
        // BluetoothFindFirstRadio Y BluetoothFindFirstDevice DEVUELVEN EL HANDLE DE BUSQUEDA Y CAPTURAN GetLastError
        public static final FunctionDescriptor FIND_FIRST = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FIND_NEXT = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        // BluetoothFindRadioClose, BluetoothFindDeviceClose Y CloseHandle
        public static final FunctionDescriptor CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor SET_SERVICE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor INSTALLED = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");

        private Desc() {}
    }

    private static final StructLayout CAP_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = CAP_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));
    private static final MethodHandle FIND_RADIO, RADIO_CLOSE, FIND_DEVICE, NEXT_DEVICE, DEVICE_CLOSE, SET_SERVICE, INSTALLED,
            CLOSE_HANDLE;

    // ELEMENTO SDP: TIPO, INICIO DE SUS DATOS Y LONGITUD EN BYTES
    private record Element(int type, int data, int length) {}

    static {
        Linker linker = Linker.nativeLinker();
        MethodHandle radio = null, radioClose = null, device = null, next = null, deviceClose = null, service = null, installed = null,
                close = null;
        try {
            SymbolLookup bt = SymbolLookup.libraryLookup("BluetoothApis.dll", Arena.global());
            SymbolLookup k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            radio = linker.downcallHandle(bt.findOrThrow("BluetoothFindFirstRadio"), Desc.FIND_FIRST, Desc.CAPTURE);
            radioClose = linker.downcallHandle(bt.findOrThrow("BluetoothFindRadioClose"), Desc.CLOSE);
            device = linker.downcallHandle(bt.findOrThrow("BluetoothFindFirstDevice"), Desc.FIND_FIRST, Desc.CAPTURE);
            next = linker.downcallHandle(bt.findOrThrow("BluetoothFindNextDevice"), Desc.FIND_NEXT);
            deviceClose = linker.downcallHandle(bt.findOrThrow("BluetoothFindDeviceClose"), Desc.CLOSE);
            service = linker.downcallHandle(bt.findOrThrow("BluetoothSetServiceState"), Desc.SET_SERVICE);
            installed = linker.downcallHandle(bt.findOrThrow("BluetoothEnumerateInstalledServices"), Desc.INSTALLED);
            close = linker.downcallHandle(k32.findOrThrow("CloseHandle"), Desc.CLOSE);
            LOGGER.info(IT, "Native BluetoothApis bound (radios, paired devices, service state)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native BluetoothApis unavailable", t);
        }
        FIND_RADIO = radio;
        RADIO_CLOSE = radioClose;
        FIND_DEVICE = device;
        NEXT_DEVICE = next;
        DEVICE_CLOSE = deviceClose;
        SET_SERVICE = service;
        INSTALLED = installed;
        CLOSE_HANDLE = close;
    }

    private Bluetooth() {}

    /** Indica si BluetoothApis quedó enlazada. */
    public static boolean available() {
        return FIND_RADIO != null;
    }

    /** Verdadero si el equipo tiene al menos un radio Bluetooth encendido y visible para Windows. */
    public static boolean radio() {
        if (!available()) return false;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment radio = openRadio(arena);
            if (radio == null) return false;
            closeRadio(radio);
            return true;
        } catch (Throwable t) {
            LOGGER.warn(IT, "Bluetooth radio lookup failed", t);
            return false;
        }
    }

    /** Dispositivos emparejados o conectados, con el servicio NAP anunciado en su caché SDP y su estado en Windows. */
    public static List<BluetoothPan.Device> devices() throws IOException {
        if (!available()) throw new IOException("La API Bluetooth de Windows no está disponible.");
        List<BluetoothPan.Device> devices = new ArrayList<>();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment info = arena.allocate(DEVICE_INFO_SIZE, 8), installed = arena.allocate(16L * MAX_SERVICES, 4);
            MemorySegment count = arena.allocate(JAVA_INT);
            MemorySegment find = findDevice(arena, info);
            if (find == null) return devices;
            try {
                do {
                    long address = info.get(JAVA_LONG, OFF_DI_ADDRESS) & 0xFFFF_FFFF_FFFFL;
                    // BluetoothEnumerateInstalledServices LISTA LOS SERVICIOS QUE WINDOWS TIENE HABILITADOS PARA EL DISPOSITIVO
                    count.set(JAVA_INT, 0, MAX_SERVICES);
                    boolean enabled = false;
                    if ((int) INSTALLED.invokeExact(MemorySegment.NULL, info, count, installed) == 0)
                        for (int i = 0; i < Math.min(count.get(JAVA_INT, 0), MAX_SERVICES); i++)
                            enabled |= NAP.equals(WinTools.guid(installed, i * 16L));
                    // EL NOMBRE LO ELIGE QUIEN CONFIGURA EL OTRO EQUIPO: TEXTO DE RADIO SIN CONTROLES NI FORMATO
                    devices.add(new BluetoothPan.Device(Text.clean(info.asSlice(OFF_DI_NAME, NAME_CHARS * 2L).getString(0, StandardCharsets.UTF_16LE), NAME_CHARS),
                            address(address), info.get(JAVA_INT, OFF_DI_CONNECTED) != 0, info.get(JAVA_INT, OFF_DI_AUTHENTICATED) != 0,
                            enabled || cachedNap(address), enabled));
                    info.set(JAVA_INT, 0, (int) DEVICE_INFO_SIZE);
                } while (devices.size() < MAX_DEVICES && (int) NEXT_DEVICE.invokeExact(find, info) != 0);
            } finally {
                int ignored = (int) DEVICE_CLOSE.invokeExact(find);
            }
        } catch (IOException | RuntimeException e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException("Bluetooth device enumeration failed", t);
        }
        return devices;
    }

    /**
     * Habilita o deshabilita el servicio NAP del dispositivo con BluetoothSetServiceState. Devuelve 0, E_INVALIDARG si ya
     * estaba en ese estado, ERROR_NOT_FOUND si el dispositivo no está emparejado, ERROR_TIMEOUT si Windows no responde en
     * 30 s u otro código Win32.
     */
    public static int nap(String address, boolean enabled) {
        if (!available()) return -1;
        long wanted = parse(address);
        // BluetoothSetServiceState INSTALA O QUITA UN CONTROLADOR Y NO TIENE PLAZO: CORRE EN UN HILO PROPIO Y, SI NO VUELVE A
        // TIEMPO, SE ABANDONA COMO UN APARTAMENTO COM COLGADO (EL HILO TERMINA SOLO CUANDO WINDOWS RESPONDA)
        FutureTask<Integer> call = new FutureTask<>(() -> setService(wanted, enabled, address));
        Threads.start("nexus-bluetooth", call);
        try {
            return call.get(SERVICE_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (TimeoutException late) {
            LOGGER.warn(IT, "BluetoothSetServiceState for {} did not return within {} ms", address, SERVICE_TIMEOUT_MS);
            return ERROR_TIMEOUT;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return ERROR_TIMEOUT;
        } catch (ExecutionException failed) {
            LOGGER.warn(IT, "BluetoothSetServiceState failed for {}", address, failed.getCause());
            return -1;
        }
    }

    // BUSCA EL DISPOSITIVO EMPAREJADO Y CAMBIA EL ESTADO DE SU SERVICIO NAP, TODO EN EL HILO QUE LLAMA
    private static int setService(long wanted, boolean enabled, String address) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment info = arena.allocate(DEVICE_INFO_SIZE, 8);
            MemorySegment find = findDevice(arena, info);
            if (find == null) return ERROR_NOT_FOUND;
            boolean found = false;
            try {
                do {
                    if ((info.get(JAVA_LONG, OFF_DI_ADDRESS) & 0xFFFF_FFFF_FFFFL) == wanted) {
                        found = true;
                        break;
                    }
                    info.set(JAVA_INT, 0, (int) DEVICE_INFO_SIZE);
                } while ((int) NEXT_DEVICE.invokeExact(find, info) != 0);
            } finally {
                int ignored = (int) DEVICE_CLOSE.invokeExact(find);
            }
            if (!found) return ERROR_NOT_FOUND;
            MemorySegment radio = openRadio(arena);
            // UNA CONDICIONAL DENTRO DE invokeExact SE TIPA COMO Object: EL HANDLE VA EN UNA VARIABLE PROPIA
            MemorySegment handle = radio == null ? MemorySegment.NULL : radio;
            try {
                return (int) SET_SERVICE.invokeExact(handle, info, WinTools.guid(arena, NAP), enabled ? SERVICE_ENABLE : SERVICE_DISABLE);
            } finally {
                if (radio != null) closeRadio(radio);
            }
        } catch (Throwable t) {
            LOGGER.warn(IT, "BluetoothSetServiceState failed for {}", address, t);
            return -1;
        }
    }

    /** Dirección Bluetooth de 48 bits desde XX:XX:XX:XX:XX:XX, con guiones o sin separadores. Lanza si no es válida. */
    public static long parse(String address) {
        String hex = address == null ? "" : address.replace(":", "").replace("-", "");
        if (!hex.matches("[0-9A-Fa-f]{12}")) throw new IllegalArgumentException("Invalid Bluetooth address");
        return Long.parseLong(hex, 16);
    }

    /** Texto XX:XX:XX:XX:XX:XX de una dirección Bluetooth de 48 bits. */
    public static String address(long address) {
        String hex = String.format("%012X", address);
        StringBuilder text = new StringBuilder(17);
        for (int i = 0; i < 12; i += 2) text.append(i == 0 ? "" : ":").append(hex, i, i + 2);
        return text.toString();
    }

    // UN REGISTRO SDP ANUNCIA NAP SI SU ServiceClassIDList (ATRIBUTO 0x0001) CONTIENE LA UUID 0x1116 EN CUALQUIERA DE SUS
    // TRES FORMAS. EL REGISTRO VIENE DEL TELEFONO: CADA LONGITUD SE ACOTA Y UN REGISTRO MAL FORMADO NO ANUNCIA NADA
    static boolean offersNap(byte[] record) {
        Element top = element(record, 0);
        if (top == null || top.type() != TYPE_SEQUENCE) return false;
        int position = top.data(), end = top.data() + top.length();
        while (position < end) {
            Element id = element(record, position);
            if (id == null || id.type() != TYPE_UINT || id.length() != 2) return false;
            int attribute = (record[id.data()] & 0xFF) << 8 | record[id.data() + 1] & 0xFF;
            Element value = element(record, id.data() + id.length());
            if (value == null) return false;
            if (attribute == SERVICE_CLASS_LIST) {
                if (value.type() != TYPE_SEQUENCE) return false;
                for (int item = value.data(); item < value.data() + value.length(); ) {
                    Element uuid = element(record, item);
                    if (uuid == null) return false;
                    if (uuid.type() == TYPE_UUID && uuid16(record, uuid) == NAP_UUID16) return true;
                    item = uuid.data() + uuid.length();
                }
                return false;
            }
            position = value.data() + value.length();
        }
        return false;
    }

    // CABECERA DE UN ELEMENTO SDP: TIPO EN LOS 5 BITS ALTOS E INDICE DE TAMAÑO EN LOS 3 BAJOS (0-4 FIJOS, 5-7 CON LONGITUD
    // DE 1, 2 O 4 BYTES). null SI EL ELEMENTO SE SALE DEL REGISTRO
    private static Element element(byte[] record, int position) {
        if (position < 0 || position >= record.length) return null;
        int type = (record[position] & 0xFF) >>> 3, index = record[position] & 0x07, header = 1;
        long length;
        if (type == 0) length = 0;
        else if (index <= 4) length = 1L << index;
        else {
            int bytes = 1 << (index - 5);
            if (position + 1 + bytes > record.length) return null;
            length = 0;
            for (int i = 0; i < bytes; i++) length = length << 8 | record[position + 1 + i] & 0xFF;
            header += bytes;
        }
        return position + header + length > record.length ? null : new Element(type, position + header, (int) length);
    }

    // UUID DE 16, 32 O 128 BITS REDUCIDA A SU FORMA CORTA. -1 SI NO PERTENECE A LA BASE DE BLUETOOTH SIG
    private static long uuid16(byte[] record, Element uuid) {
        int at = uuid.data();
        return switch (uuid.length()) {
            case 2 -> (record[at] & 0xFF) << 8 | record[at + 1] & 0xFF;
            case 4 -> (record[at] & 0xFFL) << 24 | (record[at + 1] & 0xFF) << 16 | (record[at + 2] & 0xFF) << 8 | record[at + 3] & 0xFF;
            case 16 -> {
                for (int i = 0; i < BASE_SUFFIX.length; i++) if (record[at + 4 + i] != BASE_SUFFIX[i]) yield -1;
                yield (record[at] & 0xFFL) << 24 | (record[at + 1] & 0xFF) << 16 | (record[at + 2] & 0xFF) << 8 | record[at + 3] & 0xFF;
            }
            default -> -1;
        };
    }

    // CACHE SDP DEL DISPOSITIVO EN EL REGISTRO (CLAVE CON LA DIRECCION EN 12 DIGITOS HEXADECIMALES EN MINUSCULA)
    private static boolean cachedNap(long address) {
        List<Registry.Value> records = Registry.values(Registry.HKLM, DEVICES + String.format(Locale.ROOT, "%012x", address)
                + "\\CachedServices");
        if (records == null) return false;
        for (Registry.Value record: records) if (record.data() != null && offersNap(record.data())) return true;
        return false;
    }

    // PRIMER DISPOSITIVO EMPAREJADO, AUTENTICADO O CONECTADO SIN NUEVA BUSQUEDA. null SI NO HAY NINGUNO
    private static MemorySegment findDevice(Arena arena, MemorySegment info) throws Throwable {
        MemorySegment search = arena.allocate(SEARCH_SIZE, 8), capture = arena.allocate(CAP_LAYOUT);
        search.set(JAVA_INT, 0, (int) SEARCH_SIZE);
        search.set(JAVA_INT, OFF_S_AUTHENTICATED, 1);
        search.set(JAVA_INT, OFF_S_REMEMBERED, 1);
        search.set(JAVA_INT, OFF_S_CONNECTED, 1);
        info.set(JAVA_INT, 0, (int) DEVICE_INFO_SIZE);
        MemorySegment find = (MemorySegment) FIND_DEVICE.invokeExact(capture, search, info);
        if (find.address() != 0) return find;
        int error = (int) LAST_ERROR.get(capture, 0L);
        if (error != ERROR_NO_MORE_ITEMS) LOGGER.warn(IT, "BluetoothFindFirstDevice failed: {}", error);
        return null;
    }

    // HANDLE DEL PRIMER RADIO LOCAL (SE CIERRA CON CloseHandle). null SIN RADIO
    private static MemorySegment openRadio(Arena arena) throws Throwable {
        MemorySegment params = arena.allocate(RADIO_PARAMS_SIZE, 4), radio = arena.allocate(ADDRESS), capture = arena.allocate(CAP_LAYOUT);
        params.set(JAVA_INT, 0, (int) RADIO_PARAMS_SIZE);
        MemorySegment find = (MemorySegment) FIND_RADIO.invokeExact(capture, params, radio);
        if (find.address() == 0) {
            int error = (int) LAST_ERROR.get(capture, 0L);
            if (error != ERROR_NO_MORE_ITEMS) LOGGER.warn(IT, "BluetoothFindFirstRadio failed: {}", error);
            return null;
        }
        int ignored = (int) RADIO_CLOSE.invokeExact(find);
        return radio.get(ADDRESS, 0);
    }

    private static void closeRadio(MemorySegment radio) throws Throwable {
        int ignored = (int) CLOSE_HANDLE.invokeExact(radio);
    }
}
