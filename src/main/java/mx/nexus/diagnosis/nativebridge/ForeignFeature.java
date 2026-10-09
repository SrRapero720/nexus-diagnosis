package mx.nexus.diagnosis.nativebridge;

import mx.nexus.diagnosis.NexusDiagnosis;
import mx.nexus.diagnosis.boot.CrashReporter;
import mx.nexus.diagnosis.boot.InstanceGuard;
import mx.nexus.diagnosis.boot.NativeLibs;
import mx.nexus.diagnosis.backend.HelperPipe;
import mx.nexus.diagnosis.backend.NetConfig;
import mx.nexus.diagnosis.config.Settings;
import mx.nexus.diagnosis.mcp.McpTypes;
import org.graalvm.nativeimage.hosted.Feature;
import org.graalvm.nativeimage.hosted.RuntimeForeignAccess;
import org.graalvm.nativeimage.hosted.RuntimeReflection;

// REGISTRA LLAMADAS FFM EN LA IMAGEN NATIVA CON LOS MISMOS DESCRIPTORES USADOS DURANTE LA EJECUCIÓN.
// LEER LOS DESCRIPTORES NO CARGA DLL NI CREA ENLACES NATIVOS.
public final class ForeignFeature implements Feature {

    @Override
    public void duringSetup(DuringSetupAccess access) {
        for (Class<?> record: McpTypes.records()) {
            RuntimeReflection.register(record);
            RuntimeReflection.register(record.getDeclaredFields());
            RuntimeReflection.register(record.getDeclaredMethods());
        }
        RuntimeReflection.register(Settings.class);
        RuntimeReflection.register(Settings.class.getFields());
        // EVENTO DE ACTIVACION GLOBAL Y MARCADOR ATOMICO ANTES DE UAC.
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.CREATE, InstanceGuard.Desc.STATE);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.OPEN);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.HANDLE);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.WAIT);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.SECURITY);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.FREE);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.FIND_WINDOW);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.WINDOW_PID);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.FOREGROUND);
        RuntimeForeignAccess.registerForDowncall(Elevate.Desc.MESSAGE_BOX);

        // --- NexusDiagnosis (kernel32 GetCommandLineW, para detectar el modo helper en la imagen nativa) ---
        RuntimeForeignAccess.registerForDowncall(NexusDiagnosis.Desc.GET_CMDLINE);

        // --- CrashReporter (kernel32 CreateFileW/SetFilePointerEx/SetStdHandle, stderr de la imagen GUI) ---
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

        // --- NetConfig (iphlpapi escritura + kernel32 nombre/dir + advapi32 SD/dueño): ruta privilegiada de escritura ---
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.INIT_UNI);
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

        // --- RootStore (crypt32) ---
        RuntimeForeignAccess.registerForDowncall(RootStore.Desc.OPEN_STORE);
        RuntimeForeignAccess.registerForDowncall(RootStore.Desc.ENUM_CERTS);
        RuntimeForeignAccess.registerForDowncall(RootStore.Desc.CLOSE_STORE);

        // --- Wfp (fwpuclnt): apertura del motor + enumeracion de filtros ALE ---
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.ENGINE_OPEN);
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.ENGINE_CLOSE);
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.ENUM_CREATE);
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.FILTER_ENUM);
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.ENUM_DESTROY);
        RuntimeForeignAccess.registerForDowncall(Wfp.Desc.FREE_MEM);

        // --- Etw (advapi32): muestra de sesion de traza en tiempo real acotada + consumidor por evento ---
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
