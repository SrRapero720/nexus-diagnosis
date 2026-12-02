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

/** Registra las llamadas FFM de la imagen nativa con los descriptores de ejecución sin cargar DLL ni crear enlaces. */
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
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.GET_SECURITY);
        RuntimeForeignAccess.registerForDowncall(InstanceGuard.Desc.SID_TEXT);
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

        // --- Tray (user32, shell32, kernel32): VENTANA OCULTA, BUCLE DE MENSAJES, ICONO Y MENU. WNDPROC ES UN UPCALL ---
        RuntimeForeignAccess.registerForUpcall(Tray.Desc.WNDPROC);
        RuntimeForeignAccess.registerForDowncall(Tray.Desc.WNDPROC);
        RuntimeForeignAccess.registerForDowncall(Tray.Desc.NOTIFY, Tray.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Tray.Desc.REGISTER, Tray.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Tray.Desc.CREATE, Tray.Desc.CAPTURE);
        for (FunctionDescriptor shape: List.of(Tray.Desc.UNREGISTER, Tray.Desc.POINTER, Tray.Desc.GET_MESSAGE, Tray.Desc.DISPATCH,
                Tray.Desc.POST, Tray.Desc.QUIT, Tray.Desc.MODULE, Tray.Desc.ICON, Tray.Desc.MENU, Tray.Desc.APPEND, Tray.Desc.TRACK,
                Tray.Desc.METRIC, Tray.Desc.SET_TIMER, Tray.Desc.KILL_TIMER, Tray.Desc.FILTER))
            RuntimeForeignAccess.registerForDowncall(shape);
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

        // --- TcpEstats (iphlpapi): TABLA DE CONEXIONES CON PID Y ESTATS POR CONEXION (MISMA FORMA PARA IPV4 E IPV6) ---
        RuntimeForeignAccess.registerForDowncall(TcpEstats.Desc.TABLE);
        RuntimeForeignAccess.registerForDowncall(TcpEstats.Desc.GET);
        RuntimeForeignAccess.registerForDowncall(TcpEstats.Desc.SET);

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
        // AGENDA, MARCADO Y CREDENCIALES RAS (ENUM Y STATUS CUBREN TAMBIEN DialParams, EnumDevices, Delete Y Validate)
        RuntimeForeignAccess.registerForDowncall(Ras.Desc.ENUM_ENTRIES);
        RuntimeForeignAccess.registerForDowncall(Ras.Desc.GET_PROPERTIES);
        RuntimeForeignAccess.registerForDowncall(Ras.Desc.SET_PROPERTIES);
        RuntimeForeignAccess.registerForDowncall(Ras.Desc.SET_CREDENTIALS);
        RuntimeForeignAccess.registerForDowncall(Ras.Desc.DIAL);
        RuntimeForeignAccess.registerForDowncall(Ras.Desc.HANG_UP);
        RuntimeForeignAccess.registerForDowncall(Ras.Desc.ERROR_TEXT);

        // --- NetConfig (iphlpapi, kernel32): RUTA PRIVILEGIADA DE ESCRITURA Y NOMBRE ---
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.ROW_OP);
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.SET_DNS);
        RuntimeForeignAccess.registerForDowncall(NetConfig.Desc.SET_NAME);

        // --- SecureFolder (kernel32, advapi32): CARPETAS PROTEGIDAS DEL PROCESO ELEVADO, DUEÑO, DACL Y PUNTOS DE REANALISIS ---
        RuntimeForeignAccess.registerForDowncall(SecureFolder.Desc.OPEN, SecureFolder.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(SecureFolder.Desc.PAIR, SecureFolder.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(SecureFolder.Desc.MOVE, SecureFolder.Desc.CAPTURE);
        for (FunctionDescriptor shape: List.of(SecureFolder.Desc.PAIR, SecureFolder.Desc.CLOSE, SecureFolder.Desc.FREE, SecureFolder.Desc.TO_DESCRIPTOR,
                SecureFolder.Desc.TO_TEXT, SecureFolder.Desc.GET_SECURITY, SecureFolder.Desc.SET_SECURITY, SecureFolder.Desc.DACL))
            RuntimeForeignAccess.registerForDowncall(shape);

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

        // --- Wevt (wevtapi): CONSULTA, RENDERIZADO, MENSAJE Y CANAL. TODOS MENOS EvtClose CAPTURAN GetLastError ---
        RuntimeForeignAccess.registerForDowncall(Wevt.Desc.QUERY, Wevt.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Wevt.Desc.NEXT, Wevt.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Wevt.Desc.RENDER, Wevt.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Wevt.Desc.CLOSE);
        RuntimeForeignAccess.registerForDowncall(Wevt.Desc.CONTEXT, Wevt.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Wevt.Desc.PUBLISHER, Wevt.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Wevt.Desc.FORMAT, Wevt.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Wevt.Desc.CHANNEL, Wevt.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Wevt.Desc.CHANNEL_PROPERTY, Wevt.Desc.CAPTURE);

        // --- Wifi (wlanapi) ---
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.OPEN);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.ENUM);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.QUERY);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.BSS);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.FREE);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.CLOSE);
        // CONTROL WI-FI: BARRIDO, REDES, PERFILES, CONEXION Y TEXTO DE MOTIVOS
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.SCAN);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.AVAILABLE);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.CONNECT);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.DISCONNECT);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.GET_PROFILE);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.SET_PROFILE);
        RuntimeForeignAccess.registerForDowncall(Wifi.Desc.REASON);

        // --- Win32Exception (kernel32 FormatMessageW): TEXTO DE SISTEMA DE LOS CODIGOS WIN32 Y HRESULT ---
        RuntimeForeignAccess.registerForDowncall(Win32Exception.Desc.FORMAT);

        // --- Bluetooth (BluetoothApis, kernel32): DISPOSITIVOS EMPAREJADOS Y SERVICIO NAP. LAS BUSQUEDAS CAPTURAN GetLastError ---
        RuntimeForeignAccess.registerForDowncall(Bluetooth.Desc.FIND_FIRST, Bluetooth.Desc.CAPTURE);
        RuntimeForeignAccess.registerForDowncall(Bluetooth.Desc.FIND_NEXT);
        RuntimeForeignAccess.registerForDowncall(Bluetooth.Desc.CLOSE);
        RuntimeForeignAccess.registerForDowncall(Bluetooth.Desc.SET_SERVICE);
        RuntimeForeignAccess.registerForDowncall(Bluetooth.Desc.INSTALLED);

        // --- Hotspot (combase, kernel32): ACTIVACION WINRT, HSTRING Y ESPERA QUE BOMBEA EL STA ---
        RuntimeForeignAccess.registerForDowncall(Hotspot.Desc.CREATE_STRING);
        RuntimeForeignAccess.registerForDowncall(Hotspot.Desc.DELETE_STRING);
        RuntimeForeignAccess.registerForDowncall(Hotspot.Desc.RAW_BUFFER);
        RuntimeForeignAccess.registerForDowncall(Hotspot.Desc.FACTORY);
        RuntimeForeignAccess.registerForDowncall(Hotspot.Desc.WAIT);
        RuntimeForeignAccess.registerForDowncall(Hotspot.Desc.EVENT);

        // --- WinInet (wininet): PROXY POR USUARIO CON GetLastError ---
        RuntimeForeignAccess.registerForDowncall(WinInet.Desc.SET_OPTION, WinInet.Desc.CAPTURE);

        // --- NetFlush (dnsapi, iphlpapi): CACHE DNS Y TABLA DE VECINOS ---
        RuntimeForeignAccess.registerForDowncall(NetFlush.Desc.DNS);
        RuntimeForeignAccess.registerForDowncall(NetFlush.Desc.NEIGHBORS);
    }
}
