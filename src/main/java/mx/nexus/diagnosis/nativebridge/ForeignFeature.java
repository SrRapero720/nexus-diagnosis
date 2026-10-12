package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.helper.HelperPipe;
import mx.nexus.diagnosis.NexusDiagnosis;
import mx.nexus.diagnosis.boot.CrashReporter;
import mx.nexus.diagnosis.boot.InstanceGuard;
import mx.nexus.diagnosis.boot.NativeLibs;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.mcp.McpTypes;
import me.srrapero720.waterconfig.WaterConfigConfig;
import org.graalvm.nativeimage.hosted.Feature;
import org.graalvm.nativeimage.hosted.RuntimeForeignAccess;
import org.graalvm.nativeimage.hosted.RuntimeReflection;

import java.lang.foreign.FunctionDescriptor;
import java.util.List;
import java.util.stream.Stream;

// REGISTRA LAS LLAMADAS FFM DE LA IMAGEN NATIVA CON LOS DESCRIPTORES DE EJECUCIÓN, SIN CARGAR DLL NI CREAR ENLACES.
// UNICA CLASE DE nativebridge QUE IMPORTA PAQUETES SUPERIORES: COMO FEATURE DE COMPILACION RECORRE TODO EL GRAFO REFLEXIVO
public final class ForeignFeature implements Feature {

    @Override
    public void duringSetup(DuringSetupAccess access) {
        for (Class<?> record: McpTypes.records()) {
            RuntimeReflection.register(record);
            RuntimeReflection.register(record.getDeclaredFields());
            RuntimeReflection.register(record.getDeclaredMethods());
        }
        // --- NexusConfig Y LA AUTOCONFIGURACION DE waterconfig: CAMPOS, ANOTACIONES, GENERICOS, CONSTRUCTORES Y RECORDS ---
        // waterconfig LOS LEE Y ESCRIBE POR REFLEXION; LOS BORRADORES SE COPIAN CON EL CONSTRUCTOR SIN ARGUMENTOS
        for (Class<?> owner: List.of(NexusConfig.class, WaterConfigConfig.class))
            for (Class<?> type: Stream.concat(Stream.of(owner), Stream.of(owner.getDeclaredClasses())).toList()) {
                RuntimeReflection.register(type);
                RuntimeReflection.register(type.getDeclaredFields());
                RuntimeReflection.register(type.getDeclaredConstructors());
                RuntimeReflection.register(type.getDeclaredMethods());
                RuntimeReflection.registerAllDeclaredClasses(type);
                if (type.isRecord()) RuntimeReflection.registerAllRecordComponents(type);
            }
        // EVENTO DE ACTIVACION GLOBAL Y MARCADOR ATOMICO ANTES DE UAC.
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.CREATE, InstanceGuard.Desc.STATE);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.OPEN);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.HANDLE);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.WAIT);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.WAIT_MANY);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.SECURITY);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.FREE);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.FIND_WINDOW);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.WINDOW_PID);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.FOREGROUND);
        RuntimeForeignAccess.registerForDowncall(Elevate.Desc.MESSAGE_BOX);

        // --- NexusDiagnosis (kernel32 GetCommandLineW): DETECTA EL MODO HELPER EN LA IMAGEN NATIVA ---
        RuntimeForeignAccess.registerForDowncall(NexusDiagnosis.Desc.GET_CMDLINE);

        // --- CrashReporter (kernel32 CreateFileW/SetFilePointerEx/SetStdHandle): STDERR DE LA IMAGEN GUI ---
        RuntimeForeignAccess.registerForDowncall(CrashReporter.Desc.CREATE_FILE);
        RuntimeForeignAccess.registerForDowncall(CrashReporter.Desc.SET_FILE_POINTER);
        RuntimeForeignAccess.registerForDowncall(CrashReporter.Desc.SET_STD_HANDLE);
        RuntimeForeignAccess.registerForDowncall(CrashReporter.Desc.OPEN_OS_HANDLE);
        RuntimeForeignAccess.registerForDowncall(CrashReporter.Desc.DUP_FD);
        RuntimeForeignAccess.registerForDowncall(CrashReporter.Desc.WRITE_FD);

        // --- WindowChrome (user32, dwmapi) ---
        RuntimeForeignAccess.registerForDowncall(WindowChrome.Desc.FIND_WINDOW);
        RuntimeForeignAccess.registerForDowncall(WindowChrome.Desc.DWM_SET);
        RuntimeForeignAccess.registerForDowncall(UserFolders.Desc.KNOWN_FOLDER);
        RuntimeForeignAccess.registerForDowncall(UserFolders.Desc.FREE);

        // --- NativeLibs (kernel32 AddDllDirectory/SetDefaultDllDirectories) ---
        RuntimeForeignAccess.registerForDowncall(NativeLibs.Desc.DEFAULT_DIRS);
        RuntimeForeignAccess.registerForDowncall(NativeLibs.Desc.ADD_DIR);

        // --- IcmpEcho (iphlpapi) ---
        RuntimeForeignAccess.registerForDowncall(IcmpEcho.Desc.CREATE);
        RuntimeForeignAccess.registerForDowncall(IcmpEcho.Desc.CLOSE);
        RuntimeForeignAccess.registerForDowncall(IcmpEcho.Desc.SEND4);
        RuntimeForeignAccess.registerForDowncall(IcmpEcho.Desc.SEND4, IcmpEcho.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(IcmpEcho.Desc.SEND4_EX, IcmpEcho.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(IcmpEcho.Desc.SEND6);

        // --- Iphlp (iphlpapi) ---
        RuntimeForeignAccess.registerForDowncall(Iphlp.Desc.GAA);
        RuntimeForeignAccess.registerForDowncall(Iphlp.Desc.MIB_TABLE);
        RuntimeForeignAccess.registerForDowncall(Iphlp.Desc.IF2);
        RuntimeForeignAccess.registerForDowncall(Iphlp.Desc.RESOLVE_NEIGHBOR);
        RuntimeForeignAccess.registerForDowncall(Iphlp.Desc.FREE_MIB);

        // --- DHCP RAW (ws2_32): CAPTURA SIO_RCVALL Y DHCPINFORM SIN OCUPAR UDP/68 ---
        RuntimeForeignAccess.registerForDowncall(DhcpRaw.Desc.STARTUP);
        RuntimeForeignAccess.registerForDowncall(DhcpRaw.Desc.CLEANUP);
        RuntimeForeignAccess.registerForDowncall(DhcpRaw.Desc.SOCKET, DhcpRaw.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(DhcpRaw.Desc.CLOSE);
        RuntimeForeignAccess.registerForDowncall(DhcpRaw.Desc.BIND, DhcpRaw.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(DhcpRaw.Desc.SET_OPT, DhcpRaw.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(DhcpRaw.Desc.IOCTL, DhcpRaw.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(DhcpRaw.Desc.SEND_TO, DhcpRaw.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(DhcpRaw.Desc.RECV, DhcpRaw.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(InterfaceDatagram.Desc.IOCTL, DhcpRaw.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(InterfaceDatagram.Desc.SOCKNAME, DhcpRaw.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Ras.Desc.ENUM);
        RuntimeForeignAccess.registerForDowncall(Ras.Desc.STATUS);
        RuntimeForeignAccess.registerForDowncall(Ras.Desc.PROJECTION);

        // --- NetConfig (iphlpapi, kernel32, advapi32): RUTA PRIVILEGIADA DE ESCRITURA, NOMBRE, DIRECTORIO Y DUEÑO ---
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.ROW_OP);
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.SET_DNS);
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.SET_NAME);
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.CREATE_DIR);
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.STR_TO_SD);
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.LOCAL_FREE);
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.GET_SEC_INFO);
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.SID_TO_STR);

        // --- Elevate (shell32, kernel32, ole32) ---
        RuntimeForeignAccess.registerForDowncall(Elevate.Desc.SHELL_EXEC, Elevate.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Elevate.Desc.SHELL_EXEC);
        RuntimeForeignAccess.registerForDowncall(Elevate.Desc.MOD_FILE);
        RuntimeForeignAccess.registerForDowncall(Elevate.Desc.WAIT);
        RuntimeForeignAccess.registerForDowncall(Elevate.Desc.EXIT_CODE);
        RuntimeForeignAccess.registerForDowncall(Elevate.Desc.CO_UNINIT);

        // --- HelperPipe (kernel32, advapi32) ---
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.CREATE_PIPE, HelperPipe.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.CONNECT, HelperPipe.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.CONNECT);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.INT_PTR);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.CREATE_FILE, HelperPipe.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.WAIT_PIPE);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.IO_FILE, HelperPipe.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.LOCAL_FREE);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.CUR_PROC);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.OPEN_TOKEN);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.TOKEN_INFO);
        RuntimeForeignAccess.registerForDowncall(HelperPipe.Desc.STR_TO_SD);

        // --- NetServices (advapi32) ---
        RuntimeForeignAccess.registerForDowncall(NetServices.Desc.OPEN_SC);
        RuntimeForeignAccess.registerForDowncall(NetServices.Desc.QUERY_STATUS);
        RuntimeForeignAccess.registerForDowncall(NetServices.Desc.QUERY_CONFIG);
        RuntimeForeignAccess.registerForDowncall(NetServices.Desc.CLOSE_SC);

        // --- NicHardware (setupapi, cfgmgr32, advapi32) ---
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.GET_DEVS);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.ENUM_DEV);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.GET_PROP);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.INST_ID);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.INT_PTR);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.CM_STATUS);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.REG_OPEN);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.REG_QUERY);
        // REINICIO DEL ADAPTADOR CON DIF_PROPERTYCHANGE (setupapi); TRES CAPTURAN GetLastError
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.CREATE_LIST);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.OPEN_INFO, NicHardware.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.SET_PARAMS, NicHardware.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.CALL_INSTALLER, NicHardware.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(NicHardware.Desc.GET_PARAMS);

        // --- Privilege (advapi32, kernel32) ---
        RuntimeForeignAccess.registerForDowncall(Privilege.Desc.CUR_PROC);
        RuntimeForeignAccess.registerForDowncall(Privilege.Desc.INT_PTR);
        RuntimeForeignAccess.registerForDowncall(Privilege.Desc.LOCAL_FREE);
        RuntimeForeignAccess.registerForDowncall(Privilege.Desc.TOKEN_OP);
        RuntimeForeignAccess.registerForDowncall(Privilege.Desc.TOKEN_INFO);
        RuntimeForeignAccess.registerForDowncall(Privilege.Desc.CHECK);
        RuntimeForeignAccess.registerForDowncall(Privilege.Desc.CONV_SID);

        // --- Registry (advapi32) ---
        RuntimeForeignAccess.registerForDowncall(Registry.Desc.REG_OPEN);
        RuntimeForeignAccess.registerForDowncall(Registry.Desc.REG_QUERY);
        RuntimeForeignAccess.registerForDowncall(Registry.Desc.REG_CLOSE);
        // ENUMERACION, CREACION, ESCRITURA Y BORRADO DE CLAVES (CONTROLADOR DEL ADAPTADOR Y ENTRADA DE DESINSTALACION)
        RuntimeForeignAccess.registerForDowncall(Registry.Desc.REG_ENUM);
        RuntimeForeignAccess.registerForDowncall(Registry.Desc.REG_CREATE);
        RuntimeForeignAccess.registerForDowncall(Registry.Desc.REG_SET);
        RuntimeForeignAccess.registerForDowncall(Registry.Desc.REG_DELETE_TREE);

        // --- Com (ole32, oleaut32): APARTAMENTO STA Y LAS FORMAS DE VTABLE DE WMI, TASK SCHEDULER, IShellLinkW Y HNetCfg ---
        // LAS LLAMADAS DE VTABLE USAN MANEJADORES SIN DIRECCION FIJA; CADA FORMA (VARIANT POR VALOR INCLUIDO) SE REGISTRA
        for (FunctionDescriptor shape: List.of(Com.Desc.CO_INIT, Com.Desc.CO_UNINIT, Com.Desc.CO_CREATE, Com.Desc.BLANKET,
                Com.Desc.SYS_ALLOC, Com.Desc.SYS_FREE, Com.Desc.SELF, Com.Desc.PTR, Com.Desc.PTR_PTR, Com.Desc.INT, Com.Desc.PTR_INT,
                Com.Desc.INT_PTR, Com.Desc.SET_VALUE, Com.Desc.VARIANT_NEXT, Com.Desc.OBJECT_NEXT, Com.Desc.PROPERTY_NEXT,
                Com.Desc.PROPERTY_GET, Com.Desc.EXEC_QUERY, Com.Desc.EXEC_METHOD, Com.Desc.CONNECT_SERVER, Com.Desc.TASK_CONNECT,
                Com.Desc.CREATE_FOLDER, Com.Desc.REGISTER_TASK, Com.Desc.RUN_TASK, Com.Desc.GET_OBJECT, Com.Desc.PTR_INT_PTR_PTR,
                Com.Desc.PUT))
            RuntimeForeignAccess.registerForDowncall(shape);
        // SHLoadIndirectString (shlwapi): ETIQUETAS MUI "@archivo,-id" DE Ndi\Params
        RuntimeForeignAccess.registerForDowncall(WinTools.Desc.INDIRECT);

        // --- RootStore (crypt32) ---
        RuntimeForeignAccess.registerForDowncall(RootStore.Desc.OPEN_STORE);
        RuntimeForeignAccess.registerForDowncall(RootStore.Desc.ENUM_CERTS);
        RuntimeForeignAccess.registerForDowncall(RootStore.Desc.CLOSE_STORE);

        // --- Wfp (fwpuclnt): APERTURA DEL MOTOR Y ENUMERACION DE FILTROS ALE ---
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.ENGINE_OPEN);
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.ENGINE_CLOSE);
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.ENUM_CREATE);
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.FILTER_ENUM);
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.ENUM_DESTROY);
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.FREE_MEM);

        // --- Etw (advapi32): MUESTRA ACOTADA DE UNA SESION DE TRAZA EN TIEMPO REAL Y CONSUMIDOR POR EVENTO ---
        RuntimeForeignAccess.registerForDowncall(Etw.Desc.START_TRACE);
        RuntimeForeignAccess.registerForDowncall(Etw.Desc.CONTROL_TRACE);
        RuntimeForeignAccess.registerForDowncall(Etw.Desc.ENABLE_TRACE);
        RuntimeForeignAccess.registerForDowncall(Etw.Desc.OPEN_TRACE, Etw.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Etw.Desc.PROCESS_TRACE);
        RuntimeForeignAccess.registerForDowncall(Etw.Desc.CLOSE_TRACE);
        // LOS DOS UPCALL DEL CONSUMIDOR: PRIMER registerForUpcall DEL PROYECTO (MISMA CONSTANTE Desc QUE EL RUNTIME)
        RuntimeForeignAccess.registerForUpcall(Etw.Desc.EVENT_RECORD_CB);
        RuntimeForeignAccess.registerForUpcall(Etw.Desc.BUFFER_CB);

        // TCPIP4199 (WEVTAPI): CONSULTA INCREMENTAL DEL REGISTRO SYSTEM SIN PROCESOS AUXILIARES.
        RuntimeForeignAccess.registerForDowncall(Tcpip4199.Desc.QUERY);
        RuntimeForeignAccess.registerForDowncall(Tcpip4199.Desc.NEXT);
        RuntimeForeignAccess.registerForDowncall(Tcpip4199.Desc.RENDER);
        RuntimeForeignAccess.registerForDowncall(Tcpip4199.Desc.CLOSE);

        // --- Wifi (wlanapi) ---
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.OPEN);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.ENUM);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.QUERY);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.BSS);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.FREE);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.CLOSE);
    }
}
