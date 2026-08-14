package com.nexus.diagnosis.net;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/**
 * Lecturas de solo lectura del motor de filtros de Windows (WFP) via fwpuclnt. {@link #probeEngine()} abre el
 * motor con {@code FwpmEngineOpen0}, devuelve OK o el codigo Win32 exacto y lo cierra: la prueba de que el limite
 * elevado alcanza territorio WFP. {@link #filterSummary()} enumera los filtros de las capas ALE de autorizacion
 * (connect/recv) con {@code FwpmFilterCreateEnumHandle0}/{@code FwpmFilterEnum0} y devuelve un resumen COMPACTO
 * —totales, filtros de accion BLOCK y los proveedores que los poseen— nunca structs crudos. Todo es enumerar y
 * cerrar; jamas crear ni borrar un filtro. Un usuario sin elevacion puede o no abrir/enumerar segun el ACL del
 * motor y la pertenencia a grupos, por eso se reporta el codigo observado, no uno fijo.
 */
@SuppressWarnings("restricted")
public final class Wfp {
    private static final Marker IT = MarkerManager.getMarker(Wfp.class.getSimpleName());

    // authnService DE FwpmEngineOpen0: RPC_C_AUTHN_WINNT, EL VALOR CANONICO DEL EJEMPLO MSDN
    private static final int RPC_C_AUTHN_WINNT = 10;

    // FWPM_FILTER0 x64 (200): providerKey* @40, action.type @128 (filterCondition* @120 VA 8-ALINEADO, PAD EN 116..119)
    private static final long FILTER_SIZE = 200, OFF_PROVIDERKEY = 40, OFF_ACTION = 128;
    // FWPM_PROVIDER0 x64 (64): displayData.name (LPWSTR) @16
    private static final long PROVIDER_SIZE = 64, OFF_PROV_NAME = 16;
    // FWPM_FILTER_ENUM_TEMPLATE0 x64 (72): layerKey @8, enumType @24, actionMask @56
    private static final long TEMPLATE_SIZE = 72, OFF_T_LAYER = 8, OFF_T_ENUMTYPE = 24, OFF_T_ACTIONMASK = 56;
    // FWP_ACTION_BLOCK = FWP_ACTION_FLAG_TERMINATING(0x1000) | 0x1; FWP_FILTER_ENUM_OVERLAPPING = 1 (TODOS LOS DE LA CAPA)
    private static final int FWP_ACTION_BLOCK = 0x1001, ENUM_OVERLAPPING = 1, ACTION_MASK_ALL = 0xFFFFFFFF;
    // COTAS: LOTE POR LLAMADA, TOPE TOTAL DE FILTROS Y TOPE DE PROVEEDORES RESUELTOS/EMITIDOS
    private static final int NUM_REQUESTED = 200, MAX_FILTERS = 2000, MAX_PROVIDERS_RESOLVED = 16;
    public static final int MAX_PROVIDER_NAMES = 8, MAX_PROVIDER_NAME_BYTES = 64;

    // CAPAS ALE DE AUTORIZACION (connect/recv, v4/v6): DONDE UN FIREWALL/AV/VPN BLOQUEA LA CONEXION
    private static final byte[][] ALE_LAYERS = {
            guid(0xC38D57D1, 0x05A7, 0x4C33, 0x90, 0x4F, 0x7F, 0xBC, 0xEE, 0xE6, 0x0E, 0x82),   // ALE_AUTH_CONNECT_V4
            guid(0x4A72393B, 0x319F, 0x44BC, 0x84, 0xC3, 0xBA, 0x54, 0xDC, 0xB3, 0xB6, 0xB4),   // ALE_AUTH_CONNECT_V6
            guid(0xE1CD9FE7, 0xF4B5, 0x4273, 0x96, 0xC0, 0x59, 0x2E, 0x48, 0x7B, 0x86, 0x50),   // ALE_AUTH_RECV_ACCEPT_V4
            guid(0xA3B3AB6B, 0x3564, 0x488C, 0x91, 0x17, 0xF3, 0x4E, 0x82, 0x14, 0x27, 0x63)};  // ALE_AUTH_RECV_ACCEPT_V6

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor ENGINE_OPEN = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor ENGINE_CLOSE = FunctionDescriptor.of(JAVA_INT, ADDRESS);
        // FwpmFilterCreateEnumHandle0, FwpmProviderGetByKey0
        public static final FunctionDescriptor ENUM_CREATE = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FILTER_ENUM = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor ENUM_DESTROY = FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS);
        public static final FunctionDescriptor FREE_MEM = FunctionDescriptor.ofVoid(ADDRESS);
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle ENGINE_OPEN, ENGINE_CLOSE, ENUM_CREATE, FILTER_ENUM, ENUM_DESTROY,
            PROVIDER_GET, FREE_MEM;

    static {
        MethodHandle open = null, close = null, enumCreate = null, filterEnum = null, enumDestroy = null,
                providerGet = null, freeMem = null;
        try {
            SymbolLookup fw = SymbolLookup.libraryLookup("fwpuclnt.dll", Arena.global());
            open = LINKER.downcallHandle(fw.findOrThrow("FwpmEngineOpen0"), Desc.ENGINE_OPEN);
            close = LINKER.downcallHandle(fw.findOrThrow("FwpmEngineClose0"), Desc.ENGINE_CLOSE);
            enumCreate = LINKER.downcallHandle(fw.findOrThrow("FwpmFilterCreateEnumHandle0"), Desc.ENUM_CREATE);
            filterEnum = LINKER.downcallHandle(fw.findOrThrow("FwpmFilterEnum0"), Desc.FILTER_ENUM);
            enumDestroy = LINKER.downcallHandle(fw.findOrThrow("FwpmFilterDestroyEnumHandle0"), Desc.ENUM_DESTROY);
            providerGet = LINKER.downcallHandle(fw.findOrThrow("FwpmProviderGetByKey0"), Desc.ENUM_CREATE);
            freeMem = LINKER.downcallHandle(fw.findOrThrow("FwpmFreeMemory0"), Desc.FREE_MEM);
            LOGGER.info(IT, "Native WFP bound (fwpuclnt engine open/close + filter enumeration)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native WFP unavailable: {}", t.toString());
        }
        ENGINE_OPEN = open;
        ENGINE_CLOSE = close;
        ENUM_CREATE = enumCreate;
        FILTER_ENUM = filterEnum;
        ENUM_DESTROY = enumDestroy;
        PROVIDER_GET = providerGet;
        FREE_MEM = freeMem;
    }

    private Wfp() {}

    /**
     * Resultado de abrir el motor WFP: si se abrio y el codigo Win32 exacto ({@code ERROR_SUCCESS} = 0 al abrir,
     * o el error real observado). {@link #requiresElevation()} es cierto cuando no se pudo abrir.
     */
    public record EngineProbe(boolean opened, int code) {
        public boolean requiresElevation() {
            return !opened;
        }
    }

    /**
     * Resumen compacto de los filtros WFP en las capas ALE de autorizacion: si el motor abrio, el codigo del primer
     * fallo de enumeracion (0 si todas las capas se leyeron), el total enumerado (acotado), cuantos son de accion
     * BLOCK, si se alcanzo el tope, los proveedores nombrados y cuantos hay en total. Es la respuesta a "¿hay una
     * capa de firewall/filtrado interfiriendo?".
     */
    public record FilterSummary(boolean opened, int code, int total, int blocking, boolean capped,
                                List<ProviderBlock> providers, int providerTotal) {}

    /** Un proveedor (firewall/AV/VPN o el propio Windows) y cuantos filtros BLOCK posee en las capas ALE. */
    public record ProviderBlock(String name, int blocking) {}

    /** Indica si el binding contra fwpuclnt quedo enlazado. */
    public static boolean available() {
        return ENGINE_OPEN != null && ENGINE_CLOSE != null;
    }

    // ABRE EL MOTOR WFP Y LO CIERRA; DEVUELVE EL CODIGO EXACTO. SIN elevacion SUELE FALLAR CON ERROR_ACCESS_DENIED
    public static EngineProbe probeEngine() {
        if (ENGINE_OPEN == null || ENGINE_CLOSE == null) return new EngineProbe(false, -1);
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment engineOut = ar.allocate(JAVA_LONG);
            long engine = openEngine(engineOut);
            if (engine == 0) {
                int rc = engineOut.get(JAVA_INT, 0);   // openEngine DEJA EL CODIGO EN engineOut CUANDO FALLA
                LOGGER.info(IT, "WFP engine open denied rc={} (elevated={})", rc, Privilege.elevated());
                return new EngineProbe(false, rc);
            }
            closeEngine(engine);
            LOGGER.info(IT, "WFP engine opened and closed (elevated={})", Privilege.elevated());
            return new EngineProbe(true, 0);
        }
    }

    /**
     * Enumera los filtros de las cuatro capas ALE de autorizacion y devuelve el resumen compacto. Abre el motor,
     * itera por capa con una plantilla acotada al {@code layerKey} (el template NULL devolveria miles de filtros
     * de todas las capas), cuenta total y BLOCK, dedup de los proveedores de los BLOCK, resuelve sus nombres via
     * {@code FwpmProviderGetByKey0} y libera cada bloque con {@code FwpmFreeMemory0}. Solo lectura de principio a fin.
     */
    public static FilterSummary filterSummary() {
        if (!available()) return new FilterSummary(false, -1, 0, 0, false, List.of(), 0);
        if (ENUM_CREATE == null || FILTER_ENUM == null || FREE_MEM == null) {
            // SIN LA SUPERFICIE DE ENUMERACION SOLO SE PUEDE PROBAR LA APERTURA
            EngineProbe p = probeEngine();
            return new FilterSummary(p.opened(), p.code(), 0, 0, false, List.of(), 0);
        }
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment engineOut = ar.allocate(JAVA_LONG);
            long engine = openEngine(engineOut);
            if (engine == 0) {
                int rc = engineOut.get(JAVA_INT, 0);
                LOGGER.info(IT, "WFP filter summary: engine open denied rc={} (elevated={})", rc, Privilege.elevated());
                return new FilterSummary(false, rc, 0, 0, false, List.of(), 0);
            }
            try {
                return enumerate(ar, engine);
            } finally {
                closeEngine(engine);
            }
        }
    }

    // ===================== INTERNO =====================

    // ABRE EL MOTOR; DEVUELVE EL HANDLE (!=0) O 0 DEJANDO EL CODIGO WIN32 EN engineOut[0]
    private static long openEngine(MemorySegment engineOut) {
        try {
            int rc = (int) ENGINE_OPEN.invokeExact(MemorySegment.NULL, RPC_C_AUTHN_WINNT,
                    MemorySegment.NULL, MemorySegment.NULL, engineOut);
            if (rc != 0) {
                engineOut.set(JAVA_INT, 0, rc);
                return 0;
            }
            long engine = engineOut.get(JAVA_LONG, 0);
            return engine == 0 ? 0 : engine;
        } catch (Throwable t) {
            LOGGER.debug(IT, "FwpmEngineOpen0 threw", t);
            engineOut.set(JAVA_INT, 0, -1);
            return 0;
        }
    }

    private static void closeEngine(long engine) {
        try {
            int cc = (int) ENGINE_CLOSE.invokeExact(MemorySegment.ofAddress(engine));
            if (cc != 0) LOGGER.debug(IT, "FwpmEngineClose0 rc={}", cc);
        } catch (Throwable t) {
            LOGGER.debug(IT, "FwpmEngineClose0 threw", t);
        }
    }

    // RECORRE LAS CAPAS ALE, CUENTA total/BLOCK Y RESUELVE LOS PROVEEDORES DE LOS FILTROS BLOCK. UN SOLO ARENA CONFINADO
    private static FilterSummary enumerate(Arena ar, long engine) {
        MemorySegment eng = MemorySegment.ofAddress(engine);
        // DEDUP DE PROVEEDORES DE FILTROS BLOCK POR VALOR (HEX DEL GUID); SE GUARDA EL GUID CRUDO PARA RESOLVER EL NOMBRE
        Map<String, int[]> counts = new LinkedHashMap<>();
        Map<String, byte[]> guids = new LinkedHashMap<>();
        int total = 0, blocking = 0, noProvider = 0, firstErr = 0;
        boolean capped = false;

        MemorySegment template = ar.allocate(TEMPLATE_SIZE);
        MemorySegment enumOut = ar.allocate(ADDRESS);
        MemorySegment entriesOut = ar.allocate(ADDRESS);
        MemorySegment numOut = ar.allocate(JAVA_INT);

        for (byte[] layer: ALE_LAYERS) {
            if (capped) break;
            template.fill((byte) 0);
            MemorySegment.copy(layer, 0, template, ValueLayout.JAVA_BYTE, OFF_T_LAYER, 16);
            template.set(JAVA_INT, OFF_T_ENUMTYPE, ENUM_OVERLAPPING);
            template.set(JAVA_INT, OFF_T_ACTIONMASK, ACTION_MASK_ALL);

            int rcCreate;
            try {
                rcCreate = (int) ENUM_CREATE.invokeExact(eng, template, enumOut);
            } catch (Throwable t) {
                LOGGER.debug(IT, "FwpmFilterCreateEnumHandle0 threw", t);
                continue;
            }
            if (rcCreate != 0) {
                LOGGER.debug(IT, "FwpmFilterCreateEnumHandle0 rc={}", rcCreate);
                if (firstErr == 0) firstErr = rcCreate;
                continue;
            }
            MemorySegment enumH = enumOut.get(ADDRESS, 0);
            try {
                while (!capped) {
                    int rcEnum;
                    try {
                        rcEnum = (int) FILTER_ENUM.invokeExact(eng, enumH, NUM_REQUESTED, entriesOut, numOut);
                    } catch (Throwable t) {
                        LOGGER.debug(IT, "FwpmFilterEnum0 threw", t);
                        break;
                    }
                    if (rcEnum != 0) {
                        LOGGER.debug(IT, "FwpmFilterEnum0 rc={}", rcEnum);
                        if (firstErr == 0) firstErr = rcEnum;
                        break;
                    }
                    int n = numOut.get(JAVA_INT, 0);
                    if (n <= 0) {
                        freeMem(entriesOut);   // rc==0 CON 0 ENTRADAS AUN PUEDE HABER ASIGNADO UN BLOQUE VACIO
                        break;
                    }
                    // entries ES UN BLOQUE DE PUNTEROS FWPM_FILTER0* (NO UNA TABLA PLANA): CADA ENTRADA SE REINTERPRETA
                    MemorySegment arrBase = entriesOut.get(ADDRESS, 0);
                    if (arrBase.address() != 0) {
                        MemorySegment arr = arrBase.reinterpret((long) n * 8);
                        for (int k = 0; k < n; k++) {
                            if (total >= MAX_FILTERS) {
                                capped = true;
                                break;
                            }
                            MemorySegment fptr = arr.getAtIndex(ADDRESS, k);
                            if (fptr.address() == 0) continue;
                            MemorySegment f = fptr.reinterpret(FILTER_SIZE);
                            total++;
                            if (f.get(JAVA_INT, OFF_ACTION) != FWP_ACTION_BLOCK) continue;
                            blocking++;
                            MemorySegment pk = f.get(ADDRESS, OFF_PROVIDERKEY);
                            if (pk.address() == 0) {
                                noProvider++;
                                continue;
                            }
                            byte[] key = new byte[16];
                            MemorySegment.copy(pk.reinterpret(16), ValueLayout.JAVA_BYTE, 0, key, 0, 16);
                            String hx = hex(key);
                            counts.computeIfAbsent(hx, x -> new int[1])[0]++;
                            guids.putIfAbsent(hx, key);
                        }
                    }
                    freeMem(entriesOut);
                    if (n < NUM_REQUESTED) break;   // ULTIMO LOTE DE LA CAPA
                }
            } finally {
                try {
                    int ignored = (int) ENUM_DESTROY.invokeExact(eng, enumH);
                } catch (Throwable t) {
                    LOGGER.debug(IT, "FwpmFilterDestroyEnumHandle0 threw", t);
                }
            }
        }

        List<ProviderBlock> providers = new ArrayList<>();
        if (noProvider > 0) providers.add(new ProviderBlock("(no provider)", noProvider));
        int resolved = 0;
        for (Map.Entry<String, int[]> e: counts.entrySet()) {
            if (resolved++ >= MAX_PROVIDERS_RESOLVED) break;
            String name = providerName(ar, eng, guids.get(e.getKey()));
            providers.add(new ProviderBlock(name != null ? name : "{" + e.getKey() + "}", e.getValue()[0]));
        }
        // TOTAL REAL DE PROVEEDORES DISTINTOS, ANTES DE LOS DOS TOPES (RESUELTOS Y NOMBRES EN EL CABLE)
        int providerTotal = counts.size() + (noProvider > 0 ? 1 : 0);
        LOGGER.info(IT, "WFP filter summary: total={} blocking={} providers={}/{} capped={} firstErr={} (elevated={})",
                total, blocking, providers.size(), providerTotal, capped, firstErr, Privilege.elevated());
        // firstErr SOBREVIVE SIEMPRE: UNA CAPA DENEGADA CON OTRAS LEIDAS ES UNA LECTURA PARCIAL, NO UN CERO LIMPIO
        return new FilterSummary(true, firstErr, total, blocking, capped, providers, providerTotal);
    }

    // RESUELVE EL NOMBRE DE UN PROVEEDOR POR SU GUID VIA FwpmProviderGetByKey0; null SI NO SE ENCUENTRA
    private static String providerName(Arena ar, MemorySegment eng, byte[] key) {
        if (PROVIDER_GET == null || key == null) return null;
        MemorySegment keySeg = ar.allocate(16);
        MemorySegment.copy(key, 0, keySeg, ValueLayout.JAVA_BYTE, 0, 16);
        MemorySegment provOut = ar.allocate(ADDRESS);
        try {
            int rc = (int) PROVIDER_GET.invokeExact(eng, keySeg, provOut);
            if (rc != 0) return null;
            MemorySegment prov = provOut.get(ADDRESS, 0);
            if (prov.address() == 0) return null;
            MemorySegment name = prov.reinterpret(PROVIDER_SIZE).get(ADDRESS, OFF_PROV_NAME);
            String s = wstr(name);
            freeMem(provOut);
            return s.isBlank() ? null : s;
        } catch (Throwable t) {
            LOGGER.debug(IT, "FwpmProviderGetByKey0 threw", t);
            return null;
        }
    }

    // FwpmFreeMemory0(void** p): LIBERA *p Y LO PONE A NULL; SE PASA EL SLOT QUE SOSTIENE EL BLOQUE
    private static void freeMem(MemorySegment slot) {
        try {
            FREE_MEM.invokeExact(slot);
        } catch (Throwable t) {
            LOGGER.debug(IT, "FwpmFreeMemory0 threw", t);
        }
    }

    // GUID EN LAYOUT BINARIO x64: Data1(UINT32 LE), Data2/Data3(UINT16 LE), Data4[8] TAL CUAL
    private static byte[] guid(int d1, int d2, int d3, int... d4) {
        byte[] b = new byte[16];
        b[0] = (byte) d1;
        b[1] = (byte) (d1 >>> 8);
        b[2] = (byte) (d1 >>> 16);
        b[3] = (byte) (d1 >>> 24);
        b[4] = (byte) d2;
        b[5] = (byte) (d2 >>> 8);
        b[6] = (byte) d3;
        b[7] = (byte) (d3 >>> 8);
        for (int i = 0; i < 8; i++) b[8 + i] = (byte) d4[i];
        return b;
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x: b) {
            s.append(Character.forDigit((x >>> 4) & 0xF, 16));
            s.append(Character.forDigit(x & 0xF, 16));
        }
        return s.toString();
    }

    // CADENA UTF-16 NULL-TERMINADA APUNTADA POR ptr (LPWSTR), ACOTADA DEFENSIVAMENTE
    private static String wstr(MemorySegment ptr) {
        if (ptr == null || ptr.address() == 0) return "";
        MemorySegment s = ptr.reinterpret(1024);
        StringBuilder b = new StringBuilder(64);
        for (long i = 0; i < 256; i++) {
            char c = (char) (s.get(JAVA_SHORT, i * 2) & 0xFFFF);
            if (c == 0) break;
            b.append(c);
        }
        return b.toString();
    }
}
