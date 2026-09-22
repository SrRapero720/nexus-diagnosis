package com.nexus.diagnosis;

import com.nexus.diagnosis.boot.CrashReporter;
import com.nexus.diagnosis.boot.NativeLibs;
import com.nexus.diagnosis.net.Helper;
import com.nexus.diagnosis.net.NetConfig;
import com.nexus.diagnosis.ui.components.Components;
import com.nexus.diagnosis.ui.DiagnosisController;
import com.nexus.diagnosis.win.DhcpRaw;
import com.nexus.diagnosis.win.WindowChrome;
import java.awt.image.BufferedImage;
import java.io.File;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import javafx.animation.PauseTransition;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.image.Image;
import javafx.scene.image.PixelReader;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import javafx.scene.Scene;
import javafx.stage.Stage;
import javafx.util.Duration;
import javax.imageio.ImageIO;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

// APLICACIÓN Y ARRANQUE DE NEXUS; EL LANZADOR PREPARA LOS INFORMES ANTES DE CARGAR JAVAFX.
// EL MISMO BINARIO PUEDE EJECUTAR EL HELPER ELEVADO EN LUGAR DE LA INTERFAZ.
@SuppressWarnings("restricted")
public final class NexusDiagnosis extends Application {
    static {
        // ANTES DE INICIAR LOG4J: SI SOMOS EL HELPER ELEVADO, REDIRIGE EL LOG A UNA RUTA POR-USUARIO FIJA
        // (runas HEREDA OTRO CWD; EL APPENDER POR DEFECTO CREARIA UN logs/ AJENO O PELEARIA CON LA GUI POR EL MISMO ARCHIVO)
        redirectHelperLog();
    }

    public static final String NAME = "Nexus Diagnosis";

    // VERSION DE APP EN EJECUCION: FUENTE UNICA PARA EL HANDSHAKE DEL PLANO DE CONTROL NEXUS
    // DEBE SEGUIR AL project.version DE gradle.properties (0.1.0-alpha.4)
    public static final String VERSION = "0.1.0-alpha.4";

    public static final Logger LOGGER = LogManager.getLogger("NexusDiagnosis");
    private static final Marker IT = MarkerManager.getMarker(NexusDiagnosis.class.getSimpleName());

    private static final String THEME = "/ui/nexus.css";
    private static final String ICON = "/ui/icon.png";
    private DiagnosisController controller;

    public NexusDiagnosis() {}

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
        Application.launch(NexusDiagnosis.class, args);
        LOGGER.info(IT, "{} stopped", NAME);
    }

    // CARPETA POR USUARIO DEL HELPER ELEVADO, CUYO DIRECTORIO DE TRABAJO PROVIENE DE RUNAS.
    // SE RESUELVE ANTES DE INICIAR LOG4J, SIN EMITIR MENSAJES DE LOG.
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

    // VENTANA Y CICLO DE VIDA DE LA INTERFAZ
    @Override
    public void start(Stage stage) {
        CrashReporter.attach();
        // EL TEMA VIAJA DENTRO DEL ARTEFACTO: SI FALTA, EL EMPAQUETADO ESTA ROTO
        URL theme = NexusDiagnosis.class.getResource(THEME);
        if (theme == null) {
            LOGGER.fatal(IT, "Bundled UI theme is missing ({}); the artifact is incomplete", THEME);
            throw new IllegalStateException("Missing bundled UI resource");
        }

        controller = new DiagnosisController();
        StackPane root = controller.node();
        // NEXUS_W/NEXUS_H PERMITEN DIMENSIONAR LA VENTANA PARA CAPTURAS DE VERIFICACION/SOPORTE
        Scene scene = new Scene(root, envDim("NEXUS_W", 1320), envDim("NEXUS_H", 860), Color.web(Components.SIDE));
        // LA PALETA -nx-* VIAJA COMO HOJA data: ANTES DEL TEMA, NO INLINE: UN LOOKED-UP COLOR INLINE NO CONVIERTE A Paint
        // EN UNA REGLA DE HOJA (EL -fx-background-color DEL .root TIRABA ClassCastException). ASI SON COLORES TIPADOS
        String palette = ".root {" + Components.tokens() + "}";
        scene.getStylesheets().add("data:text/css;base64," + Base64.getEncoder().encodeToString(palette.getBytes(StandardCharsets.UTF_8)));
        scene.getStylesheets().add(theme.toExternalForm());

        stage.setTitle(NAME);
        URL icon = NexusDiagnosis.class.getResource(ICON);
        if (icon == null) throw new IllegalStateException("Missing bundled application icon: " + ICON);
        for (int size: new int[]{16, 24, 32, 48, 64, 128, 256}) {
            Image image = new Image(icon.toExternalForm(), size, size, true, true);
            if (image.isError())
                throw new IllegalStateException("Cannot load bundled application icon", image.getException());
            stage.getIcons().add(image);
        }
        stage.setScene(scene);
        // MINIMOS BAJOS: LA UI ES RESPONSIVE Y SE REACOMODA AL ENCOGERLA
        stage.setMinWidth(560);
        stage.setMinHeight(520);
        stage.show();
        controller.startDeepDiagnosis();
        LOGGER.info(IT, "UI ready");

        applyDarkChrome(0);
        maybeSnapshot(scene);
    }

    @Override
    public void stop() {
        if (controller != null) controller.close();
    }

    // TINTA LA BARRA DE TITULO EN OSCURO; REINTENTA POR SI EL HWND AUN NO EXISTE JUSTO TRAS show()
    private void applyDarkChrome(int attempt) {
        if (WindowChrome.applyDark(NAME) || attempt >= 5) return;
        PauseTransition retry = new PauseTransition(Duration.millis(120));
        retry.setOnFinished(e -> applyDarkChrome(attempt + 1));
        retry.play();
    }

    private static double envDim(String var, double fallback) {
        try {
            String v = System.getenv(var);
            if (v != null) return Double.parseDouble(v);
        } catch (NumberFormatException ignored) {
            // VALOR POR DEFECTO
        }
        return fallback;
    }

    // SMOKE TEST / SOPORTE: NEXUS_SHOT CAPTURA LA ESCENA A PNG Y SALE (VALIDA EL RENDER, INCLUIDO EL .exe NATIVO)
    private void maybeSnapshot(Scene scene) {
        String target = System.getenv("NEXUS_SHOT");
        if (target == null || target.isBlank()) return;

        String delay = System.getenv("NEXUS_SHOT_MS");
        PauseTransition wait = new PauseTransition(Duration.millis(delay == null ? 1600 : Double.parseDouble(delay)));
        wait.setOnFinished(e -> {
            try {
                WritableImage img = scene.snapshot(null);
                PixelReader pr = img.getPixelReader();
                int w = (int) img.getWidth(), h = (int) img.getHeight();
                BufferedImage out = new BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB);
                for (int y = 0; y < h; y++)
                    for (int x = 0; x < w; x++) out.setRGB(x, y, pr.getArgb(x, y));
                ImageIO.write(out, "png", new File(target));
                LOGGER.info(IT, "Scene snapshot written to {}", target);
            } catch (Throwable ex) {
                // EL .exe DE UN SOLO ARCHIVO NO EMBEBE LAS DLL DE AWT (SOLO ESTE HOOK LAS USA): DEGRADA SIN TUMBAR LA UI
                LOGGER.error(IT, "Snapshot to {} failed", target, ex);
            }
            Platform.exit();
        });
        wait.play();
    }

    // TIPOS AUXILIARES
    // DESCRIPTOR FFM PURO — SEPARADO PARA QUE ForeignFeature LO LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor GET_CMDLINE = FunctionDescriptor.of(ValueLayout.ADDRESS);

        private Desc() {}
    }

}
