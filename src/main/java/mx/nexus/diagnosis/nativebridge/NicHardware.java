package mx.nexus.diagnosis.nativebridge;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.IOException;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.ArrayList;
import java.util.List;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.*;
import mx.nexus.diagnosis.data.Device;

// ENUMERA TARJETAS DE RED PRESENTES CON SETUPAPI Y CFGMGR32, SIN ELEVACIÓN NI PROCESOS AUXILIARES.
// LEE FABRICANTE, BUS PCI/USB, VERSIÓN, FECHA Y PROVEEDOR DEL CONTROLADOR, Y CÓDIGO DE PROBLEMA; REINICIA EL DISPOSITIVO.
@SuppressWarnings("restricted")
public final class NicHardware {
    private static final Marker IT = MarkerManager.getMarker(NicHardware.class.getSimpleName());

    // GUID_DEVCLASS_NET: CLASE DE LOS ADAPTADORES DE RED Y PREFIJO DE SUS CLAVES DE CONTROLADOR
    private static final String NET_CLASS = "4d36e972-e325-11ce-bfc1-08002be10318";
    // DIGCF_PRESENT: SOLO DISPOSITIVOS PRESENTES (EXCLUYE LOS FANTASMA CM_PROB_PHANTOM)
    private static final int DIGCF_PRESENT = 0x02;
    // SP_DEVINFO_DATA x64 (32 BYTES): cbSize@0, ClassGuid@4 (16), DevInst@20 (DWORD), Reserved@24 (ULONG_PTR)
    private static final long DEVINFO_SIZE = 32, OFF_DEVINST = 20;
    // SP_PROPCHANGE_PARAMS (20 BYTES): ClassInstallHeader{cbSize=8, InstallFunction}@0, StateChange@8, Scope@12, HwProfile@16
    private static final int PROPCHANGE_SIZE = 20, DIF_PROPERTYCHANGE = 0x12, DICS_PROPCHANGE = 3, DICS_FLAG_GLOBAL = 1;
    // SP_DEVINSTALL_PARAMS_W x64 (584 BYTES, pshpack8): cbSize@0, Flags@4 ... DriverPath[260]@60
    private static final int DEVINSTALL_SIZE = 584, DI_NEEDRESTART = 0x80, DI_NEEDREBOOT = 0x100;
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
        // REINICIO: SetupDiCreateDeviceInfoList, SetupDiOpenDeviceInfoW, SetupDiSetClassInstallParamsW,
        // SetupDiCallClassInstaller Y SetupDiGetDeviceInstallParamsW (LOS TRES PRIMEROS QUE FALLAN DEJAN GetLastError)
        public static final FunctionDescriptor CREATE_LIST = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor OPEN_INFO = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor SET_PARAMS = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT);
        public static final FunctionDescriptor CALL_INSTALLER = FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor GET_PARAMS = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final Linker.Option CAPTURE = Linker.Option.captureCallState("GetLastError");

        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final StructLayout CAP_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle LAST_ERROR = CAP_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));
    private static final MethodHandle SETUP_GET, SETUP_ENUM, SETUP_PROP, SETUP_INSTID, SETUP_DESTROY,
            CM_STATUS, REG_OPEN, REG_QUERY, REG_CLOSE, CREATE_LIST, OPEN_INFO, SET_PARAMS, CALL_INSTALLER, GET_PARAMS;

    static {
        MethodHandle get = null, en9 = null, prop = null, instId = null, destroy = null,
                cm = null, regOpen = null, regQuery = null, regClose = null,
                createList = null, openInfo = null, setParams = null, callInstaller = null, getParams = null;
        try {
            SymbolLookup setup = SymbolLookup.libraryLookup("setupapi.dll", Arena.global());
            SymbolLookup cfg = SymbolLookup.libraryLookup("cfgmgr32.dll", Arena.global());
            SymbolLookup adv = SymbolLookup.libraryLookup("advapi32.dll", Arena.global());
            get = LINKER.downcallHandle(setup.findOrThrow("SetupDiGetClassDevsW"), Desc.GET_DEVS);
            en9 = LINKER.downcallHandle(setup.findOrThrow("SetupDiEnumDeviceInfo"), Desc.ENUM_DEV);
            prop = LINKER.downcallHandle(setup.findOrThrow("SetupDiGetDeviceRegistryPropertyW"), Desc.GET_PROP);
            instId = LINKER.downcallHandle(setup.findOrThrow("SetupDiGetDeviceInstanceIdW"), Desc.INST_ID);
            destroy = LINKER.downcallHandle(setup.findOrThrow("SetupDiDestroyDeviceInfoList"), Desc.INT_PTR);
            createList = LINKER.downcallHandle(setup.findOrThrow("SetupDiCreateDeviceInfoList"), Desc.CREATE_LIST);
            openInfo = LINKER.downcallHandle(setup.findOrThrow("SetupDiOpenDeviceInfoW"), Desc.OPEN_INFO, Desc.CAPTURE);
            setParams = LINKER.downcallHandle(setup.findOrThrow("SetupDiSetClassInstallParamsW"), Desc.SET_PARAMS, Desc.CAPTURE);
            callInstaller = LINKER.downcallHandle(setup.findOrThrow("SetupDiCallClassInstaller"), Desc.CALL_INSTALLER, Desc.CAPTURE);
            getParams = LINKER.downcallHandle(setup.findOrThrow("SetupDiGetDeviceInstallParamsW"), Desc.GET_PARAMS);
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
        CREATE_LIST = createList;
        OPEN_INFO = openInfo;
        SET_PARAMS = setParams;
        CALL_INSTALLER = callInstaller;
        GET_PARAMS = getParams;
        CM_STATUS = cm;
        REG_OPEN = regOpen;
        REG_QUERY = regQuery;
        REG_CLOSE = regClose;
    }

    private NicHardware() {}

    // METADATOS DEL DISPOSITIVO: NOMBRE, FABRICANTE, BUS, CONTROLADOR Y PROBLEMA.
    // EL CÓDIGO DE PROBLEMA CERO INDICA UN DISPOSITIVO SANO.
    public record NicDevice(String friendly, String manufacturer, String busType, String driverVersion,
                            String driverDate, String driverProvider, int problemCode, String problemText) {
        public boolean healthy() {
            return problemCode == 0;
        }
    }

    /** Identidad PnP de un adaptador: ID de instancia y subclave de controlador {4d36e972-…}\NNNN. */
    public record Device(String instanceId, String driverKey) {}

    // INDICA SI EL ENLACE NATIVO CONTRA SETUPAPI QUEDO ENLAZADO Y LA ENUMERACION ES INVOCABLE.
    public static boolean available() {
        return SETUP_GET != null && SETUP_ENUM != null && SETUP_PROP != null;
    }

    // ENUMERA LOS DISPOSITIVOS DE RED PRESENTES Y EXTRAE SUS METADATOS DE HARDWARE Y DRIVER
    public static List<NicDevice> devices() {
        List<NicDevice> out = new ArrayList<>();
        each((ar, hdev, data) -> {
            out.add(readDevice(ar, hdev, data));
            return false;
        });
        return out;
    }

    /** Dispositivo presente cuyo NetCfgInstanceId coincide con el GUID de la interfaz, o null si no tiene identidad PnP. */
    public static Device device(String guid) {
        String wanted = guid.replace("{", "").replace("}", "");
        Device[] found = {null};
        each((ar, hdev, data) -> {
            String driver = regProp(ar, hdev, data, SPDRP_DRIVER);
            if (driver.isBlank()) return false;
            String config = Registry.sz(Registry.HKLM, CLASS_PATH + driver, "NetCfgInstanceId");
            if (config == null || !config.replace("{", "").replace("}", "").equalsIgnoreCase(wanted)) return false;
            found[0] = new Device(instanceId(ar, hdev, data), driver);
            return true;
        });
        return found[0];
    }

    /**
     * Detiene y vuelve a iniciar el dispositivo (DIF_PROPERTYCHANGE con DICS_PROPCHANGE) para que el controlador relea
     * sus parámetros; false si Windows dejó el cambio pendiente de reiniciar el equipo. Requiere elevación.
     */
    public static boolean restart(String instanceId) throws IOException {
        if (CREATE_LIST == null || CALL_INSTALLER == null) throw new IOException("SetupAPI no está disponible.");
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment hdev = (MemorySegment) CREATE_LIST.invokeExact(WinTools.guid(ar, NET_CLASS), MemorySegment.NULL);
            if (hdev.address() == -1L) throw new IOException("Windows no abrió la lista de dispositivos.");
            try {
                MemorySegment cap = ar.allocate(CAP_LAYOUT);
                MemorySegment data = ar.allocate(DEVINFO_SIZE);
                data.set(JAVA_INT, 0, (int) DEVINFO_SIZE);
                if ((int) OPEN_INFO.invokeExact(cap, hdev, WinTools.wide(ar, instanceId), MemorySegment.NULL, 0, data) == 0)
                    throw new IOException("El dispositivo del adaptador ya no está disponible (código " + (int) LAST_ERROR.get(cap, 0L) + ").");
                MemorySegment params = ar.allocate(PROPCHANGE_SIZE);
                params.set(JAVA_INT, 0, 8);
                params.set(JAVA_INT, 4, DIF_PROPERTYCHANGE);
                params.set(JAVA_INT, 8, DICS_PROPCHANGE);
                params.set(JAVA_INT, 12, DICS_FLAG_GLOBAL);
                if ((int) SET_PARAMS.invokeExact(cap, hdev, data, params, PROPCHANGE_SIZE) == 0)
                    throw new IOException("Windows rechazó los parámetros de reinicio (código " + (int) LAST_ERROR.get(cap, 0L) + ").");
                if ((int) CALL_INSTALLER.invokeExact(cap, DIF_PROPERTYCHANGE, hdev, data) == 0)
                    throw new IOException("Windows no pudo reiniciar el adaptador (código " + (int) LAST_ERROR.get(cap, 0L) + ").");
                // EL INSTALADOR DE CLASE MARCA DI_NEEDREBOOT/DI_NEEDRESTART SI NO PUDO DETENER EL DISPOSITIVO EN CALIENTE
                MemorySegment install = ar.allocate(DEVINSTALL_SIZE, 8);
                install.set(JAVA_INT, 0, DEVINSTALL_SIZE);
                if ((int) GET_PARAMS.invokeExact(hdev, data, install) == 0) return true;
                return (install.get(JAVA_INT, 4) & (DI_NEEDREBOOT | DI_NEEDRESTART)) == 0;
            } finally {
                destroy(hdev);
            }
        } catch (IOException e) {
            throw e;
        } catch (Throwable t) {
            throw new IOException("SetupAPI falló al reiniciar el adaptador.", t);
        }
    }

    // EMPAREJA UN DISPOSITIVO POR NOMBRE AMIGABLE/DESCRIPCION (EL DE Adapter.description()) DENTRO DE UN INVENTARIO YA
    // LEIDO CON devices(); null SI NINGUNO CUADRA
    public static NicDevice forName(String name, List<NicDevice> all) {
        if (name == null || name.isBlank()) return null;
        for (NicDevice d: all) if (d.friendly().equalsIgnoreCase(name)) return d;
        for (NicDevice d: all)
            if (!d.friendly().isBlank() && (d.friendly().contains(name) || name.contains(d.friendly()))) return d;
        return null;
    }

    // TRADUCE UN CODIGO CM_PROB_* DE NODO DE DISPOSITIVO A UN TEXTO LEGIBLE; PUBLICO PARA PRUEBAS.
    public static String problemText(int code) {
        return switch (code) {
            case 0 -> "Correcto";
            case 1 -> "Sin configurar";
            case 10 -> "No se puede iniciar (falló el inicio)";
            case 14 -> "Reinicio requerido";
            case 18 -> "Requiere reinstalar los controladores";
            case 19 -> "Registro dañado";
            case 22 -> "Deshabilitado";
            case 24 -> "Dispositivo ausente";
            case 28 -> "Sin controlador instalado";
            case 31 -> "Falló la carga del controlador";
            case 43 -> "El dispositivo informó un problema (error 43)";
            case 45 -> "Dispositivo desconectado";
            case -1 -> "Estado no disponible";
            default -> "Código de problema " + code;
        };
    }

    // ===================== HELPERS NATIVOS =====================

    // VISITA CADA DISPOSITIVO DE RED PRESENTE HASTA QUE EL VISITANTE DEVUELVA true
    private interface Visitor {
        boolean visit(Arena ar, MemorySegment hdev, MemorySegment data);
    }

    private static void each(Visitor visitor) {
        if (SETUP_GET == null) return;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment hdev;
            try {
                hdev = (MemorySegment) SETUP_GET.invokeExact(WinTools.guid(ar, NET_CLASS), MemorySegment.NULL, MemorySegment.NULL, DIGCF_PRESENT);
            } catch (Throwable t) {
                throw new IllegalStateException("SetupDiGetClassDevs failed", t);
            }
            if (hdev.address() == -1L) {
                LOGGER.warn(IT, "SetupDiGetClassDevs returned INVALID_HANDLE_VALUE");
                return;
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
                    if (ok == 0 || visitor.visit(ar, hdev, data)) break;   // ERROR_NO_MORE_ITEMS: FIN DE LA LISTA
                }
            } finally {
                destroy(hdev);
            }
        } catch (RuntimeException e) {
            LOGGER.warn(IT, "net device enumeration failed", e);
        }
    }

    // EXTRAE UN DISPOSITIVO: NOMBRE, FABRICANTE, BUS (DEL HARDWARE ID), DRIVER (DEL REGISTRO) Y PROBLEMA DEL NODO
    private static NicDevice readDevice(Arena ar, MemorySegment hdev, MemorySegment data) {
        String friendly = regProp(ar, hdev, data, SPDRP_FRIENDLYNAME);
        if (friendly.isBlank()) friendly = regProp(ar, hdev, data, SPDRP_DEVICEDESC);
        String mfg = regProp(ar, hdev, data, SPDRP_MFG);
        // BUS: EL PREFIJO DEL HARDWARE ID (PCI\... VS USB\...) DELATA PCIe DEL MARVELL Y USB DEL TP-LINK
        String bus = busPrefix(regProp(ar, hdev, data, SPDRP_HARDWAREID));
        if (bus.isBlank()) bus = busPrefix(instanceId(ar, hdev, data));
        // METADATOS DE DRIVER: LA SUBCLAVE Control\Class\{...}\NNNN APUNTADA POR SPDRP_DRIVER
        String[] dm = driverMeta(ar, regProp(ar, hdev, data, SPDRP_DRIVER));
        int problem = devNodeProblem(ar, data.get(JAVA_INT, OFF_DEVINST));
        return new NicDevice(friendly, mfg, bus, dm[0], dm[1], dm[2], problem, problemText(problem));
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
            rc = (int) REG_OPEN.invokeExact(HKLM, WinTools.wide(ar, CLASS_PATH + driverKey), 0, KEY_READ, hkeyOut);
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
            rc = (int) REG_QUERY.invokeExact(hkey, WinTools.wide(ar, name), MemorySegment.NULL, MemorySegment.NULL, buf, cb);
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
