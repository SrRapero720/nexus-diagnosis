package com.nexus.diagnosis.net;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.List;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/**
 * Metadatos de hardware y driver de las tarjetas de red (§9) via SetupAPI y cfgmgr32, sin privilegios de
 * administrador. Enumera la clase de dispositivos GUID_DEVCLASS_NET presentes y de cada uno saca nombre,
 * fabricante, tipo de bus (PCI/USB, del hardware id), version/fecha/proveedor del driver (leidos de la
 * subclave Control\Class del registro) y el codigo de problema del nodo (CM_PROB_*). No lanza procesos.
 */
@SuppressWarnings("restricted")
public final class NicHardware {
    private static final Marker IT = MarkerManager.getMarker(NicHardware.class.getSimpleName());

    // DIGCF_PRESENT: SOLO DISPOSITIVOS PRESENTES (EXCLUYE LOS FANTASMA CM_PROB_PHANTOM)
    private static final int DIGCF_PRESENT = 0x02;
    // SP_DEVINFO_DATA x64 (32 BYTES): cbSize@0, ClassGuid@4 (16), DevInst@20 (DWORD), Reserved@24 (ULONG_PTR)
    private static final long DEVINFO_SIZE = 32, OFF_DEVINST = 20;
    // SPDRP: DEVICEDESC 0, HARDWAREID 1, DRIVER 9 (SUBCLAVE Class\{...}\NNNN), MFG 0xB, FRIENDLYNAME 0xC
    private static final int SPDRP_DEVICEDESC = 0x00, SPDRP_HARDWAREID = 0x01, SPDRP_DRIVER = 0x09,
            SPDRP_MFG = 0x0B, SPDRP_FRIENDLYNAME = 0x0C;
    private static final int DN_HAS_PROBLEM = 0x00000400;
    // HKLM Y KEY_READ PARA LEER LA SUBCLAVE DE DRIVER DEL DISPOSITIVO (NO REQUIERE ELEVACION)
    private static final MemorySegment HKLM = MemorySegment.ofAddress(0x80000002L);
    private static final int KEY_READ = 0x20019;
    private static final String CLASS_PATH = "SYSTEM\\CurrentControlSet\\Control\\Class\\";
    private static final int PROP_BUF = 4096, VALUE_BUF = 1024, INSTID_CHARS = 512;

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor GET_DEVS = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor ENUM_DEV = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor GET_PROP = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor INST_ID = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS);
        // SetupDiDestroyDeviceInfoList, RegCloseKey
        public static final FunctionDescriptor INT_PTR = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        public static final FunctionDescriptor CM_STATUS = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT);
        public static final FunctionDescriptor REG_OPEN = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor REG_QUERY = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS);
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle SETUP_GET, SETUP_ENUM, SETUP_PROP, SETUP_INSTID, SETUP_DESTROY,
            CM_STATUS, REG_OPEN, REG_QUERY, REG_CLOSE;

    static {
        MethodHandle get = null, en9 = null, prop = null, instId = null, destroy = null,
                cm = null, regOpen = null, regQuery = null, regClose = null;
        try {
            SymbolLookup setup = SymbolLookup.libraryLookup("setupapi.dll", Arena.global());
            SymbolLookup cfg = SymbolLookup.libraryLookup("cfgmgr32.dll", Arena.global());
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            get = LINKER.downcallHandle(setup.findOrThrow("SetupDiGetClassDevsW"), Desc.GET_DEVS);
            en9 = LINKER.downcallHandle(setup.findOrThrow("SetupDiEnumDeviceInfo"), Desc.ENUM_DEV);
            prop = LINKER.downcallHandle(setup.findOrThrow("SetupDiGetDeviceRegistryPropertyW"), Desc.GET_PROP);
            instId = LINKER.downcallHandle(setup.findOrThrow("SetupDiGetDeviceInstanceIdW"), Desc.INST_ID);
            destroy = LINKER.downcallHandle(setup.findOrThrow("SetupDiDestroyDeviceInfoList"), Desc.INT_PTR);
            cm = LINKER.downcallHandle(cfg.findOrThrow("CM_Get_DevNode_Status"), Desc.CM_STATUS);
            regOpen = LINKER.downcallHandle(adv.findOrThrow("RegOpenKeyExW"), Desc.REG_OPEN);
            regQuery = LINKER.downcallHandle(adv.findOrThrow("RegQueryValueExW"), Desc.REG_QUERY);
            regClose = LINKER.downcallHandle(adv.findOrThrow("RegCloseKey"), Desc.INT_PTR);
            LOGGER.info(IT, "Native NIC hardware bound (setupapi, cfgmgr32, advapi32)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native NIC hardware unavailable: {}", t.toString());
        }
        SETUP_GET = get;
        SETUP_ENUM = en9;
        SETUP_PROP = prop;
        SETUP_INSTID = instId;
        SETUP_DESTROY = destroy;
        CM_STATUS = cm;
        REG_OPEN = regOpen;
        REG_QUERY = regQuery;
        REG_CLOSE = regClose;
    }

    private NicHardware() {}

    /**
     * Metadatos de un dispositivo de red: nombre, fabricante, bus (PCI/USB), driver (version/fecha/proveedor)
     * y el codigo de problema del nodo con su descripcion. {@link #healthy()} es cierto sin problema (codigo 0).
     */
    public record NicDevice(String friendly, String manufacturer, String busType, String driverVersion,
                            String driverDate, String driverProvider, int problemCode, String problemText) {
        public boolean healthy() {
            return problemCode == 0;
        }
    }

    /** Indica si el binding contra SetupAPI quedo enlazado y la enumeracion es invocable. */
    public static boolean available() {
        return SETUP_GET != null && SETUP_ENUM != null && SETUP_PROP != null;
    }

    // ENUMERA LOS DISPOSITIVOS DE RED PRESENTES Y EXTRAE SUS METADATOS DE HARDWARE Y DRIVER
    public static List<NicDevice> devices() {
        List<NicDevice> out = new ArrayList<>();
        if (SETUP_GET == null) return out;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment hdev;
            try {
                hdev = (MemorySegment) SETUP_GET.invokeExact(netClassGuid(ar), MemorySegment.NULL, MemorySegment.NULL, DIGCF_PRESENT);
            } catch (Throwable t) {
                throw new IllegalStateException("SetupDiGetClassDevs failed", t);
            }
            if (hdev.address() == -1L) {
                LOGGER.warn(IT, "SetupDiGetClassDevs returned INVALID_HANDLE_VALUE");
                return out;
            }
            try {
                MemorySegment data = ar.allocate(DEVINFO_SIZE);
                data.set(JAVA_INT, 0, (int) DEVINFO_SIZE);   // cbSize OBLIGATORIO ANTES DE ENUMERAR
                for (int idx = 0; ; idx++) {
                    int ok;
                    try {
                        ok = (int) SETUP_ENUM.invokeExact(hdev, idx, data);
                    } catch (Throwable t) {
                        throw new IllegalStateException("SetupDiEnumDeviceInfo failed", t);
                    }
                    if (ok == 0) break;   // ERROR_NO_MORE_ITEMS: FIN DE LA LISTA
                    out.add(readDevice(ar, hdev, data));
                }
            } finally {
                destroy(hdev);
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "devices() failed", e);
        }
        return out;
    }

    // EMPAREJA UN DISPOSITIVO POR NOMBRE AMIGABLE/DESCRIPCION (EL DE Adapter.description()); null SI NINGUNO CUADRA
    public static NicDevice forName(String name) {
        if (name == null || name.isBlank()) return null;
        List<NicDevice> all = devices();
        for (NicDevice d: all) if (d.friendly().equalsIgnoreCase(name)) return d;
        for (NicDevice d: all) if (!d.friendly().isBlank() && (d.friendly().contains(name) || name.contains(d.friendly()))) return d;
        return null;
    }

    /** Traduce un codigo CM_PROB_* de nodo de dispositivo a un texto legible; publico para pruebas. */
    public static String problemText(int code) {
        return switch (code) {
            case 0 -> "OK";
            case 1 -> "Not configured";
            case 10 -> "Cannot start (failed start)";
            case 14 -> "Restart required";
            case 18 -> "Reinstall drivers";
            case 19 -> "Registry corrupted";
            case 22 -> "Disabled";
            case 24 -> "Device not present";
            case 28 -> "No driver installed";
            case 31 -> "Driver failed to load";
            case 43 -> "Device reported a problem (error 43)";
            case 45 -> "Device not connected";
            case -1 -> "Status unavailable";
            default -> "Problem code " + code;
        };
    }

    // ===================== HELPERS NATIVOS =====================

    // EXTRAE UN DISPOSITIVO: NOMBRE, FABRICANTE, BUS (DEL HARDWARE ID), DRIVER (DEL REGISTRO) Y PROBLEMA DEL NODO
    private static NicDevice readDevice(Arena ar, MemorySegment hdev, MemorySegment data) {
        String friendly = regProp(ar, hdev, data, SPDRP_FRIENDLYNAME);
        if (friendly.isBlank()) friendly = regProp(ar, hdev, data, SPDRP_DEVICEDESC);
        String mfg = regProp(ar, hdev, data, SPDRP_MFG);
        // BUS: EL PREFIJO DEL HARDWARE ID (PCI\... vs USB\...) DELATA PCIe DEL MARVELL Y USB DEL TP-LINK
        String bus = busPrefix(regProp(ar, hdev, data, SPDRP_HARDWAREID));
        if (bus.isBlank()) bus = busPrefix(instanceId(ar, hdev, data));
        // METADATOS DE DRIVER: LA SUBCLAVE Control\Class\{...}\NNNN APUNTADA POR SPDRP_DRIVER
        String[] dm = driverMeta(ar, regProp(ar, hdev, data, SPDRP_DRIVER));
        int problem = devNodeProblem(ar, data.get(JAVA_INT, OFF_DEVINST));
        return new NicDevice(friendly, mfg, bus, dm[0], dm[1], dm[2], problem, problemText(problem));
    }

    // GUID_DEVCLASS_NET {4d36e972-e325-11ce-bfc1-08002be10318}: Data1 LE, Data2/3 LE, Data4 EN ORDEN DE BYTES
    private static MemorySegment netClassGuid(Arena ar) {
        MemorySegment g = ar.allocate(16);
        g.set(JAVA_INT, 0, 0x4d36e972);
        g.set(JAVA_SHORT, 4, (short) 0xe325);
        g.set(JAVA_SHORT, 6, (short) 0x11ce);
        byte[] tail = {(byte) 0xbf, (byte) 0xc1, 0x08, 0x00, 0x2b, (byte) 0xe1, 0x03, 0x18};
        MemorySegment.copy(MemorySegment.ofArray(tail), 0, g, 8, 8);
        return g;
    }

    // PREFIJO DE BUS DE UN HARDWARE/INSTANCE ID (LO ANTERIOR AL PRIMER '\'), EN MAYUSCULAS
    private static String busPrefix(String id) {
        int slash = id.indexOf('\\');
        return slash > 0 ? id.substring(0, slash).toUpperCase() : "";
    }

    // UNA PROPIEDAD SPDRP COMO CADENA (REG_SZ / PRIMER STRING DE REG_MULTI_SZ), O "" SI FALLA
    private static String regProp(Arena ar, MemorySegment hdev, MemorySegment data, int prop) {
        MemorySegment buf = ar.allocate(PROP_BUF);
        int ok;
        try {
            ok = (int) SETUP_PROP.invokeExact(hdev, data, prop, MemorySegment.NULL, buf, PROP_BUF, MemorySegment.NULL);
        } catch (Throwable t) {
            return "";
        }
        return ok == 0 ? "" : wstr0(buf, PROP_BUF / 2);
    }

    // ID DE INSTANCIA DEL DISPOSITIVO (PCI\...\..., USB\...\...); RESPALDO PARA EL BUS SI FALTA EL HARDWARE ID
    private static String instanceId(Arena ar, MemorySegment hdev, MemorySegment data) {
        MemorySegment buf = ar.allocate((long) INSTID_CHARS * 2);
        int ok;
        try {
            ok = (int) SETUP_INSTID.invokeExact(hdev, data, buf, INSTID_CHARS, MemorySegment.NULL);
        } catch (Throwable t) {
            return "";
        }
        return ok == 0 ? "" : wstr0(buf, INSTID_CHARS);
    }

    // VERSION/FECHA/PROVEEDOR DEL DRIVER LEIDOS DE HKLM\...\Class\{driverKey}; DRIVER DESACTUALIZADO ES DIAGNOSTICO
    private static String[] driverMeta(Arena ar, String driverKey) {
        String[] r = {"", "", ""};
        if (driverKey.isBlank()) return r;
        MemorySegment hkeyOut = ar.allocate(ADDRESS);
        int rc;
        try {
            rc = (int) REG_OPEN.invokeExact(HKLM, wide(ar, CLASS_PATH + driverKey), 0, KEY_READ, hkeyOut);
        } catch (Throwable t) {
            return r;
        }
        if (rc != 0) return r;
        MemorySegment hkey = hkeyOut.get(ADDRESS, 0);
        try {
            r[0] = regValue(ar, hkey, "DriverVersion");
            r[1] = regValue(ar, hkey, "DriverDate");
            r[2] = regValue(ar, hkey, "ProviderName");
        } finally {
            try {
                int ignored = (int) REG_CLOSE.invokeExact(hkey);
            } catch (Throwable t) {
                LOGGER.debug(IT, "RegCloseKey failed", t);
            }
        }
        return r;
    }

    // UN VALOR REG_SZ DE UNA CLAVE ABIERTA, O "" SI NO EXISTE / FALLA
    private static String regValue(Arena ar, MemorySegment hkey, String name) {
        MemorySegment buf = ar.allocate(VALUE_BUF);
        MemorySegment cb = ar.allocate(JAVA_INT);
        cb.set(JAVA_INT, 0, VALUE_BUF);
        int rc;
        try {
            rc = (int) REG_QUERY.invokeExact(hkey, wide(ar, name), MemorySegment.NULL, MemorySegment.NULL, buf, cb);
        } catch (Throwable t) {
            return "";
        }
        return rc == 0 ? wstr0(buf, VALUE_BUF / 2) : "";
    }

    // ESTADO Y PROBLEMA DEL NODO (CM_Get_DevNode_Status): 0 SANO, CODIGO CM_PROB_* SI DN_HAS_PROBLEM, -1 SI FALLA
    private static int devNodeProblem(Arena ar, int devInst) {
        if (CM_STATUS == null) return -1;
        MemorySegment st = ar.allocate(JAVA_INT);
        MemorySegment pb = ar.allocate(JAVA_INT);
        int rc;
        try {
            rc = (int) CM_STATUS.invokeExact(st, pb, devInst, 0);
        } catch (Throwable t) {
            return -1;
        }
        if (rc != 0) return -1;   // CR_SUCCESS = 0
        return (st.get(JAVA_INT, 0) & DN_HAS_PROBLEM) != 0 ? pb.get(JAVA_INT, 0) : 0;
    }

    private static void destroy(MemorySegment hdev) {
        try {
            int ignored = (int) SETUP_DESTROY.invokeExact(hdev);
        } catch (Throwable t) {
            LOGGER.debug(IT, "SetupDiDestroyDeviceInfoList failed", t);
        }
    }

    // CADENA UTF-16 NULL-TERMINADA NATIVA A PARTIR DE UN String JAVA (PARA PWSTR DE ENTRADA)
    private static MemorySegment wide(Arena ar, String s) {
        MemorySegment seg = ar.allocate((s.length() + 1L) * 2);
        for (int i = 0; i < s.length(); i++) seg.set(JAVA_SHORT, (long) i * 2, (short) s.charAt(i));
        seg.set(JAVA_SHORT, (long) s.length() * 2, (short) 0);
        return seg;
    }

    // CADENA UTF-16 NULL-TERMINADA LEIDA DE seg DESDE EL OFFSET 0, ACOTADA A maxChars
    private static String wstr0(MemorySegment seg, int maxChars) {
        StringBuilder b = new StringBuilder(64);
        for (int i = 0; i < maxChars; i++) {
            char c = (char) (seg.get(JAVA_SHORT, (long) i * 2) & 0xFFFF);
            if (c == 0) break;
            b.append(c);
        }
        return b.toString();
    }
}
