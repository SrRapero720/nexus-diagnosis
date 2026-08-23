package com.nexus.diagnosis;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.file.Files;
import java.nio.file.Path;

import com.nexus.diagnosis.boot.NativeLibs;
import com.nexus.diagnosis.boot.CrashReporter;
import com.nexus.diagnosis.net.Helper;
import com.nexus.diagnosis.net.NetConfig;
import com.nexus.diagnosis.ui.DiagnosisApp;
import com.nexus.diagnosis.win.DhcpRaw;
import javafx.application.Application;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

/**
 * Punto de entrada de Nexus Diagnosis.
 * Vive fuera de {@link Application} para que JavaFX arranque desde el classpath sin modulos. El mismo binario
 * relanzado con {@code --helper=<id>} corre el helper elevado en vez de la GUI.
 */
@SuppressWarnings("restricted")
public final class NexusDiagnosis {
    static {
        // ANTES DE INICIAR LOG4J: SI SOMOS EL HELPER ELEVADO, REDIRIGE EL LOG A UNA RUTA POR-USUARIO FIJA
        // (runas HEREDA OTRO CWD; EL APPENDER POR DEFECTO CREARIA UN logs/ AJENO O PELEARIA CON LA GUI POR EL MISMO ARCHIVO)
        redirectHelperLog();
    }

    public static final String NAME = "Nexus Diagnosis";

    // VERSION DE APP EN EJECUCION: FUENTE UNICA PARA EL HANDSHAKE DEL PLANO DE CONTROL NEXUS
    // DEBE SEGUIR AL project.version DE gradle.properties (0.1.0-alpha.4)
    public static final String VERSION = "0.1.0-alpha.4";

    // DESCRIPTOR FFM PURO — SEPARADO PARA QUE ForeignFeature LO LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor GET_CMDLINE = FunctionDescriptor.of(ValueLayout.ADDRESS);
        private Desc() {}
    }

    public static final Logger LOGGER = LogManager.getLogger("NexusDiagnosis");
    private static final Marker IT = MarkerManager.getMarker(NexusDiagnosis.class.getSimpleName());

    private NexusDiagnosis() {}

    public static void main(String[] args) {
        CrashReporter.install();
        // FRONTERA DE ENTRADA DE UN PROCESO A PUNTO DE TENER DERECHOS DE ADMIN: SWITCH PRESENTE PERO INVALIDO -> RECHAZO Y SALIDA
        if (Helper.hasHelperSwitch(args)) {
            Helper.Switches sw = Helper.switches(args);
            if (sw == null) {
                LOGGER.warn(IT, "helper switches present but incomplete or malformed; refusing to run");
                System.exit(2);
                return;
            }
            System.exit(Helper.run(sw));
            return;
        }
        LOGGER.info(IT, "{} starting - {} {} on {}", NAME, System.getProperty("os.name"), System.getProperty("os.arch"), Runtime.version());
        // AUTOEXTRAE LAS DLL EMBEBIDAS Y FIJA java.library.path ANTES DE QUE JAVAFX CARGUE PRISM/GLASS
        NativeLibs.prepare();
        if (!NetConfig.available()) LOGGER.warn(IT, "privileged network configuration bindings are unavailable");
        if (!DhcpRaw.available()) LOGGER.warn(IT, "raw DHCP audit bindings are unavailable");
        Application.launch(DiagnosisApp.class, args);
        LOGGER.info(IT, "{} stopped", NAME);
    }

    /**
     * Carpeta de datos por usuario ({@code %LOCALAPPDATA%\NexusDiagnosis}) para el helper elevado, cuyo CWD lo
     * hereda de {@code runas} y no es el de la aplicacion portable. No registra nada: corre antes que Log4j.
     */
    public static Path dataDir() {
        return CrashReporter.dataDir();
    }

    // DETECTA EL MODO HELPER POR LA LINEA DE COMANDOS (NO POR args, AUN NO DISPONIBLES) Y FIJA nexus.logdir/nexus.logfile.
    // LA GUI NO SE TOCA: ES PORTABLE Y SU logs/ RELATIVO AL CWD ES EL DISENO
    private static void redirectHelperLog() {
        try {
            // sun.java.command SOLO EXISTE EN HotSpot; ProcessHandle.commandLine() VIENE VACIO EN WINDOWS.
            // EN LA IMAGEN NATIVA AMBOS FALLAN Y EL HELPER PELEARIA POR EL LOG DE LA GUI: GetCommandLineW ES LA FUENTE FIABLE
            String cmd = System.getProperty("sun.java.command", "");
            boolean helper = cmd.contains("--helper=");
            if (!helper) helper = nativeCommandLine().contains("--helper=");
            if (!helper) return;
            Path dir = dataDir().resolve("helper");
            try {
                Files.createDirectories(dir);
            } catch (Exception ignored) {
                // SI NO SE PUEDE CREAR, SE FIJA LA PROPIEDAD IGUAL Y LOG4J DEGRADA A CONSOLA SIN TOCAR EL CWD HEREDADO
            }
            System.setProperty("nexus.logdir", dir.toString());
            System.setProperty("nexus.logfile", "helper");
        } catch (Throwable ignored) {
            // NUNCA IMPEDIR EL ARRANQUE POR LA REDIRECCION DEL LOG
        }
    }

    // LINEA DE COMANDOS DEL PROPIO PROCESO VIA kernel32 GetCommandLineW: AUTORITATIVA EN HotSpot Y EN IMAGEN NATIVA.
    // SIN LOGGING NI ASIGNACION: CORRE ANTES DE QUE LOG4J ESTE LISTO; DEVUELVE "" SI EL FFM NO ESTA DISPONIBLE
    private static String nativeCommandLine() {
        try {
            SymbolLookup k32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
            MethodHandle h = Linker.nativeLinker().downcallHandle(k32.findOrThrow("GetCommandLineW"), Desc.GET_CMDLINE);
            MemorySegment p = (MemorySegment) h.invokeExact();
            if (p.address() == 0) return "";
            p = p.reinterpret(65536);   // BUFFER ESTATICO DEL SO; SOLO SE LEE, LIMITE DE 32K WCHARS
            StringBuilder b = new StringBuilder(256);
            for (long i = 0; i < 32768; i++) {
                char c = (char) (p.get(ValueLayout.JAVA_SHORT, i * 2) & 0xFFFF);
                if (c == 0) break;
                b.append(c);
            }
            return b.toString();
        } catch (Throwable t) {
            return "";
        }
    }
}
