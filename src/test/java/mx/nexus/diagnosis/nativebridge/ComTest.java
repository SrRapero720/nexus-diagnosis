package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.TestShell;
import mx.nexus.diagnosis.support.Threads;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

// EL APARTAMENTO COM Y WMI CONTRA WINDOWS EN MODO SOLO LECTURA: NINGUNA PRUEBA CREA, CAMBIA NI EJECUTA TAREAS.
class ComTest {
    private static final String CLSID_SCHEDULER = "0f87369f-a4e5-4cfc-bd3e-73e6154572dd", IID_SERVICE = "2faba4c7-4da9-4013-9697-20cc3fd40f85";

    @Test
    void workRunsOnOneApartmentThreadAndNestedWorkRunsInline() throws Exception {
        String[] names = Com.run(10_000, scope -> new String[]{Thread.currentThread().getName(),
                Com.run(10_000, inner -> Thread.currentThread().getName())});
        assertEquals("nexus-com", names[0]);
        assertEquals("nexus-com", names[1]);
    }

    @Test
    void isolatedWorkNeverWaitsBehindTheSharedQueue() throws Exception {
        // UN TRABAJO LARGO RETIENE nexus-com: EL AISLADO CORRE EN SU PROPIO APARTAMENTO Y TERMINA CON EL
        Thread holder = Threads.start("com-holder", () -> {
            try {
                Com.run(10_000, scope -> {
                    try { Thread.sleep(1_500); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
                    return null;
                });
            } catch (IOException ignored) { /* LA PRUEBA SOLO NECESITA OCUPAR EL APARTAMENTO. */ }
        });
        Thread.sleep(200);
        long started = System.nanoTime();
        String name = Com.isolated(10_000, scope -> {
            scope.create(CLSID_SCHEDULER, IID_SERVICE);
            return Thread.currentThread().getName();
        });
        long elapsedMs = (System.nanoTime() - started) / 1_000_000;
        assertEquals("nexus-com-isolated", name);
        assertTrue(elapsedMs < 1_000, "isolated work waited " + elapsedMs + " ms behind the shared apartment");
        holder.join(5_000);
        Thread.sleep(200);
        assertTrue(Thread.getAllStackTraces().keySet().stream().noneMatch(thread -> thread.getName().equals("nexus-com-isolated") && thread.isAlive()),
                "the isolated apartment ends with its only job");
    }

    @Test
    void contextOptionsReachTheNetAdapterProvider() throws Exception {
        long expected = TestShell.firstLong(TestShell.ps("@(Get-NetAdapter -IncludeHidden).Count"));
        assumeTrue(expected > 0, "PowerShell reported no adapters");
        int[] counts = Com.run(60_000, scope -> {
            MemorySegment services = Wmi.connect(scope, "ROOT\\StandardCimv2");
            long deadline = System.nanoTime() + 30_000_000_000L;
            return new int[]{Wmi.query(scope, services, "SELECT * FROM MSFT_NetAdapter", deadline, "IncludeHidden").size(),
                    Wmi.query(scope, services, "SELECT * FROM MSFT_NetAdapter", deadline).size()};
        });
        // IncludeHidden VIAJA EN EL IWbemContext COMO EL SWITCH DEL CMDLET; SIN EL, LOS MINIPUERTOS OCULTOS NO APARECEN
        assertEquals(expected, counts[0]);
        assertTrue(counts[1] <= counts[0]);
    }

    private record Stores(List<Wmi.Instance> persistent, List<Wmi.Instance> active, Wmi.Instance again) {}

    @Test
    void policyStoreOptionSelectsTheStoreAndPathsRefetchTheSameObject() throws Exception {
        Stores stores = Com.run(60_000, scope -> {
            MemorySegment services = Wmi.connect(scope, "ROOT\\StandardCimv2");
            long deadline = System.nanoTime() + 30_000_000_000L;
            List<Wmi.Instance> active = Wmi.query(scope, services, "SELECT * FROM MSFT_NetIPAddress", deadline);
            return new Stores(Wmi.query(scope, services, "SELECT * FROM MSFT_NetIPAddress", deadline, "PolicyStore=PersistentStore"),
                    active, Wmi.get(scope, services, active.getFirst().path()));
        });
        // Store VALE 0 EN EL ALMACEN PERSISTENTE Y 1 EN EL ACTIVO (ValueMap DE LA CLASE); PolicyStore ELIGE CUAL SE LEE
        for (Wmi.Instance row: stores.persistent()) assertEquals(0L, row.get("Store"));
        for (Wmi.Instance row: stores.active()) {
            assertEquals(1L, row.get("Store"));
            assertFalse(row.path().isBlank(), "cada objeto raiz conoce su __RELPATH");
        }
        assertEquals(stores.active().getFirst().get("IPAddress"), stores.again().get("IPAddress"));
    }

    @Test
    void methodsTakeInputParametersAndReturnTheirOutputObject() throws Exception {
        String expected = Registry.sz(Registry.HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductName");
        assumeTrue(expected != null && !expected.isBlank(), "no ProductName to compare");
        Wmi.Call call = Com.run(30_000, scope -> Wmi.invoke(scope, Wmi.connect(scope, "ROOT\\default"), "StdRegProv", "GetStringValue",
                Map.of("hDefKey", 0x80000002L, "sSubKeyName", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "sValueName", "ProductName")));
        // hDefKey ES uint32 Y VIAJA COMO VT_I4; EL PARAMETRO DE SALIDA sValue VUELVE EN EL MISMO OBJETO QUE ReturnValue
        assertEquals(0L, call.code());
        assertEquals(expected, call.out().get("sValue"));
    }

    @Test
    void deletingABogusPathReachesTheProviderWithoutTouchingAnything() {
        Com.ComException refused = assertThrows(Com.ComException.class, () -> Com.run(30_000, scope -> {
            Wmi.delete(scope, Wmi.connect(scope, "ROOT\\StandardCimv2"), "MSFT_NetRoute.InstanceID=\"nexus-bogus\"", "PolicyStore=ActiveStore");
            return null;
        }));
        assertTrue(refused.code() < 0);
    }

    @Test
    void wmiValuesKeepCimTypesAndUnsignedNumbers() throws Exception {
        List<Wmi.Instance> rows = Com.run(60_000, scope -> Wmi.query(scope, Wmi.connect(scope, "ROOT\\cimv2"),
                "SELECT * FROM Win32_OperatingSystem", System.nanoTime() + 30_000_000_000L));
        assertEquals(1, rows.size());
        Wmi.Instance os = rows.getFirst();
        assertInstanceOf(String.class, os.get("Caption"));
        // UINT64 LLEGA COMO TEXTO EN EL VARIANT Y DEBE SALIR NUMERICO; LA FECHA DMTF SALE EN ISO-8601
        assertInstanceOf(Long.class, os.get("TotalVisibleMemorySize"));
        assertTrue(((String) os.get("LastBootUpTime")).matches("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{7}[+-]\\d{2}:\\d{2}"));
        assertEquals("UInt64", os.properties().stream().filter(p -> p.name().equals("TotalVisibleMemorySize")).findFirst().orElseThrow().type());
    }

    @Test
    void taskSchedulerIsReadableAndMissingFoldersKeepTheirCode() throws Exception {
        String path = Com.run(30_000, scope -> {
            MemorySegment service = scope.create(CLSID_SCHEDULER, IID_SERVICE);
            MemorySegment empty = scope.variant();
            Com.check(Com.call(service, 10, Com.Desc.TASK_CONNECT, empty, empty, empty, empty), "ITaskService.Connect");
            MemorySegment root = scope.object(service, 7, Com.Desc.PTR_PTR, "ITaskService.GetFolder", scope.bstr("\\"));
            Com.ComException missing = assertThrows(Com.ComException.class, () -> scope.object(service, 7, Com.Desc.PTR_PTR,
                    "ITaskService.GetFolder", scope.bstr("\\NexusDiagnosisTestMissing")));
            assertEquals(0x80070002, missing.code());
            // GetTasks CON TASK_ENUM_HIDDEN SOLO LEE: EJERCITA LA FORMA (this, int, out) SIN CAMBIAR NADA
            assertTrue(scope.number(scope.object(root, 14, Com.Desc.INT_PTR, "ITaskFolder.GetTasks", 1), 7, "Count") >= 0);
            return scope.text(root, 8, "ITaskFolder.Path");
        });
        assertEquals("\\", path);
    }

    @Test
    void queueTimeDoesNotCountAgainstTheDeadline() throws Exception {
        Thread first = Thread.ofPlatform().start(() -> {
            try {
                Com.run(10_000, scope -> pause(1_500));
            } catch (Exception ignored) {}
        });
        Thread.sleep(200);
        // ESPERA ~1.3 s EN COLA CON UN PLAZO DE 500 ms: EL PLAZO SOLO CORRE DESDE QUE EMPIEZA
        assertEquals("done", Com.run(500, scope -> "done"));
        first.join();
    }

    @Test
    void overdueWorkHandsThePendingQueueToANewApartment() throws Exception {
        Thread first = Thread.ofPlatform().start(() -> assertThrows(IOException.class, () -> Com.run(300, scope -> pause(3_000))));
        Thread.sleep(100);
        long started = System.nanoTime();
        assertEquals("done", Com.run(10_000, scope -> "done"));
        // LA LLAMADA COLGADA CONSERVA SU HILO HASTA 3 s; EL TRABAJO EN COLA TERMINA EN OTRO APARTAMENTO MUCHO ANTES
        assertTrue(System.nanoTime() - started < 2_000_000_000L);
        first.join();
    }

    private static String pause(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return "slept";
    }

    @Test
    void indirectStringsResolveFromTheirResource() {
        String raw = Registry.sz(Registry.HKLM, "SYSTEM\\CurrentControlSet\\Services\\Dhcp", "DisplayName");
        assumeTrue(raw != null && raw.startsWith("@"), "no MUI display name to resolve");
        String text = WinTools.indirect(raw);
        assertFalse(text.isBlank());
        assertFalse(text.startsWith("@"));
        assertEquals("Plain label", WinTools.indirect("Plain label"));
    }

    @Test
    void dmtfTimesFollowDotNetFormats() {
        assertEquals("2026-04-13T22:03:02.0290000-06:00", Wmi.dmtf("20260413220302.029000-360"));
        assertEquals("2026-04-13T22:03:02.0000000+05:30", Wmi.dmtf("20260413220302.000000+330"));
        assertEquals("00:30:00", Wmi.dmtf("00000000003000.000000:000"));
        assertEquals("2.23:54:14.5000000", Wmi.dmtf("00000002235414.500000:000"));
        assertEquals("10675199.02:48:05.4775807", Wmi.dmtf("99999999235959.000000:000"));
        assertEquals("2026****220302.000000-360", Wmi.dmtf("2026****220302.000000-360"));
    }
}
