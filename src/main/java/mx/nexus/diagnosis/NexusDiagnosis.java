package mx.nexus.diagnosis;

import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.helper.Helper;
import mx.nexus.diagnosis.boot.CrashReporter;
import mx.nexus.diagnosis.boot.Installation;
import mx.nexus.diagnosis.config.NexusConfig;
import mx.nexus.diagnosis.mcp.McpServer;
import mx.nexus.diagnosis.boot.NativeLibs;
import mx.nexus.diagnosis.ui.components.Components;
import mx.nexus.diagnosis.ui.DiagnosisController;
import mx.nexus.diagnosis.ui.SceneCapture;
import mx.nexus.diagnosis.ui.screens.SetupScreen;
import mx.nexus.diagnosis.nativebridge.DhcpRaw;
import mx.nexus.diagnosis.nativebridge.WindowChrome;
import mx.nexus.diagnosis.boot.InstanceGuard;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.support.Threads;
import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Properties;
import javafx.animation.FadeTransition;
import javafx.animation.PauseTransition;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.geometry.Rectangle2D;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import javafx.scene.Scene;
import javafx.stage.Screen;
import javafx.stage.Stage;
import javafx.util.Duration;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

// APLICACIÓN Y ARRANQUE DE NEXUS; EL LANZADOR PREPARA LOS INFORMES ANTES DE CARGAR JAVAFX.
// EL MISMO BINARIO PUEDE EJECUTAR EL HELPER ELEVADO EN LUGAR DE LA INTERFAZ.
@SuppressWarnings("restricted")
public final class NexusDiagnosis extends Application {
    static {
        // ANTES DE INICIAR LOG4J: GUI Y HELPER ESCRIBEN EN CARPETAS POR USUARIO FIJAS; EL CWD DE UNA APP
        // INSTALADA ES Program Files Y EL HELPER NO DEBE PELEAR CON LA GUI POR EL MISMO ARCHIVO
        configureLogs();
    }

    public static final String NAME = "Nexus Diagnosis";
    // CAPTURA SIN VENTANA NI ELEVACION PARA VERIFICAR EL RENDER; LA COPIA INSTALADA LO IGNORA
    public static final boolean SMOKE = Boolean.parseBoolean(Installation.env("NEXUS_SMOKE"));

    // VERSION DE APP EN EJECUCION (MCP, REGISTRO DE DESINSTALACION E INFORMES); processResources LA COPIA DE gradle.properties
    public static final String VERSION = version();

    public static final Logger LOGGER = LogManager.getLogger("NexusDiagnosis");
    private static final Marker IT = MarkerManager.getMarker(NexusDiagnosis.class.getSimpleName());

    private static final String THEME = "/ui/nexus.css";
    private static final String ICON = "/ui/icon.png";
    private static final String INTRO = "/ui/banner-diagnosis.png";
    private DiagnosisController controller;
    private McpServer mcp;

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
        // EL Setup LEE ESTE CODIGO PARA LIMPIAR O CONSERVAR LA CARPETA DE INSTALACION
        if (setup(args) != null || List.of(args).contains("--uninstall")) System.exit(SetupScreen.exitCode());
    }

    // version.properties VIAJA DENTRO DEL ARTEFACTO CON EL version DE gradle.properties; SI FALTA, EL EMPAQUETADO ESTA ROTO
    private static String version() {
        try (InputStream in = NexusDiagnosis.class.getResourceAsStream("/version.properties")) {
            Properties properties = new Properties();
            if (in != null) properties.load(in);
            String version = properties.getProperty("version", "").strip();
            if (!version.isEmpty()) return version;
        } catch (IOException ignored) {
            // SE TRATA IGUAL QUE UN RECURSO AUSENTE
        }
        throw new IllegalStateException("Missing bundled version resource");
    }

    // RUTA DEL INSTALADOR EN --install=<ruta>, O null FUERA DEL MODO DE INSTALACION.
    private static String setup(String[] args) {
        for (String arg: args) if (arg.startsWith("--install=")) return arg.substring("--install=".length());
        return null;
    }

    /** Aplica la paleta y el tema empaquetados a una escena. */
    public static void theme(Scene scene) {
        // EL TEMA VIAJA DENTRO DEL ARTEFACTO: SI FALTA, EL EMPAQUETADO ESTA ROTO
        URL theme = NexusDiagnosis.class.getResource(THEME);
        if (theme == null) {
            LOGGER.fatal(IT, "Bundled UI theme is missing ({}); the artifact is incomplete", THEME);
            throw new IllegalStateException("Missing bundled UI resource");
        }
        // LA PALETA -nx-* VIAJA COMO HOJA data: ANTES DEL TEMA Y NO EN LINEA: UN COLOR BUSCADO EN LINEA NO SE CONVIERTE A Paint
        // EN UNA REGLA DE HOJA (EL -fx-background-color DEL .root LANZARIA ClassCastException). ASI SON COLORES TIPADOS
        String palette = ".root {" + Components.tokens() + "}";
        scene.getStylesheets().add("data:text/css;base64," + Base64.getEncoder().encodeToString(palette.getBytes(StandardCharsets.UTF_8)));
        scene.getStylesheets().add(theme.toExternalForm());
    }

    /** Asigna el icono empaquetado a la ventana en todos sus tamaños. */
    public static void icons(Stage stage) {
        URL icon = NexusDiagnosis.class.getResource(ICON);
        if (icon == null) throw new IllegalStateException("Missing bundled application icon: " + ICON);
        for (int size: new int[]{16, 24, 32, 48, 64, 128, 256}) {
            Image image = new Image(icon.toExternalForm(), size, size, true, true);
            if (image.isError())
                throw new IllegalStateException("Cannot load bundled application icon", image.getException());
            stage.getIcons().add(image);
        }
    }

    // CARPETA POR USUARIO DEL HELPER ELEVADO, CUYO DIRECTORIO DE TRABAJO PROVIENE DE RUNAS.
    // SE RESUELVE ANTES DE INICIAR LOG4J, SIN EMITIR MENSAJES DE LOG.
    public static Path dataDir() {
        return CrashReporter.dataDir();
    }

    // DETECTA EL MODO HELPER POR LA LINEA DE COMANDOS (NO POR args, AUN NO DISPONIBLES) Y FIJA nexus.logdir/nexus.logfile.
    // UN nexus.logdir YA DEFINIDO (PRUEBAS) SE RESPETA.
    private static void configureLogs() {
        try {
            // sun.java.command SOLO EXISTE EN HotSpot; ProcessHandle.commandLine() VIENE VACIO EN WINDOWS.
            // EN LA IMAGEN NATIVA AMBOS FALLAN Y EL HELPER PELEARIA POR EL LOG DE LA GUI: GetCommandLineW ES LA FUENTE FIABLE
            String cmd = System.getProperty("sun.java.command", "");
            boolean helper = cmd.contains("--helper=");
            if (!helper) helper = nativeCommandLine().contains("--helper=");
            if (helper) System.setProperty("nexus.logfile", "helper");
            // LA PROPIEDAD DEL SISTEMA PREVALECE SOBRE LOG4J_CONFIGURATION_FILE: EL ENTORNO NO ELIGE LA CONFIGURACION
            System.setProperty("log4j2.configurationFile", "log4j2.xml");
            String level = Installation.env("NEXUS_LOG_LEVEL");
            if (level != null) System.setProperty("nexus.loglevel", level);
            if (System.getProperty("nexus.logdir") != null) return;
            // SI NO SE PUEDE CREAR, SE FIJA LA PROPIEDAD IGUAL Y LOG4J DEGRADA A CONSOLA SIN TOCAR EL CWD
            System.setProperty("nexus.logdir", CrashReporter.own(dataDir(), helper ? "helper" : "logs").toString());
        } catch (Throwable ignored) {
            // NUNCA IMPEDIR EL ARRANQUE POR LA CONFIGURACION DEL LOG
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
        String[] raw = getParameters().getRaw().toArray(String[]::new);
        if (!SMOKE && (!InstanceGuard.allowLaunch(raw) || !Privilege.elevated())) {
            Platform.exit();
            return;
        }
        CrashReporter.attach();
        String setup = setup(raw);
        if (setup != null || List.of(raw).contains("--uninstall")) {
            new SetupScreen(stage, setup == null ? null : Path.of(setup)).show();
            return;
        }

        // SOLO LA INTERFAZ CARGA Y GUARDA settings.toml; LA CAPTURA DE VERIFICACION USA LOS VALORES DE CODIGO
        if (!SMOKE) NexusConfig.register(CrashReporter.configDir());
        controller = new DiagnosisController();
        StackPane root = controller.node();
        // 16:9 SOBRE EL AREA UTIL DEL MONITOR PRINCIPAL: EN RESOLUCIONES BAJAS NUNCA EXCEDE LA PANTALLA.
        // NEXUS_W/NEXUS_H PERMITEN DIMENSIONAR LA VENTANA PARA CAPTURAS DE VERIFICACION/SOPORTE
        Rectangle2D screen = Screen.getPrimary().getVisualBounds();
        double width = Math.min(screen.getWidth() * 0.85, screen.getHeight() * 0.85 * 16 / 9);
        Scene scene = new Scene(root, envNumber("NEXUS_W", width), envNumber("NEXUS_H", width * 9 / 16), Color.web(Components.SIDE));
        theme(scene);
        stage.setTitle(NAME);
        icons(stage);
        stage.setScene(scene);
        // MINIMOS BAJOS: LA UI ES RESPONSIVE Y SE REACOMODA AL ENCOGERLA
        stage.setMinWidth(Math.min(560, screen.getWidth()));
        stage.setMinHeight(Math.min(520, screen.getHeight()));
        if (SMOKE) Platform.setImplicitExit(false);
        else {
            intro(root);
            stage.show();
        }
        controller.start();
        if (!SMOKE) InstanceGuard.listen(() -> Platform.runLater(() -> {
            stage.setIconified(false);
            stage.show();
            stage.toFront();
            stage.requestFocus();
        }), () -> Platform.runLater(() -> {
            LOGGER.info(IT, "Closing on request of the installer");
            Platform.exit();
        }));
        if (!SMOKE) controller.startDeepDiagnosis();
        LOGGER.info(IT, "UI ready");

        if (!SMOKE) {
            try {
                mcp = McpServer.open(controller);
                LOGGER.info(IT, "MCP ready at {} (token: {})", mcp.url(), CrashReporter.configDir().resolve(".nexus-mcp").resolve("token"));
            } catch (Exception failure) {
                LOGGER.error(IT, "MCP could not start on port 1032", failure);
            }
        }

        if (!SMOKE) applyDarkChrome(0);
        maybeSnapshot(scene);
    }

    // CIERRE DETERMINISTA EN UN SOLO CAMINO: ESCUCHA DE INSTANCIA, MCP, DIAGNOSTICO Y AL FINAL LOS HILOS COMPARTIDOS,
    // CADA UNO CON SU ESPERA ACOTADA
    @Override
    public void stop() {
        InstanceGuard.close();
        if (mcp != null) mcp.close();
        if (controller != null) controller.close();
        Threads.close(1_000);
    }

    // INTRO: EL BANNER CUBRE LA VENTANA MIENTRAS ARRANCA EL DIAGNOSTICO Y SE DESVANECE HACIA LA INTERFAZ
    private static void intro(StackPane root) {
        URL url = NexusDiagnosis.class.getResource(INTRO);
        if (url == null) throw new IllegalStateException("Missing bundled intro banner: " + INTRO);
        ImageView banner = new ImageView(new Image(url.toExternalForm()));
        banner.setPreserveRatio(true);
        banner.setSmooth(true);
        banner.fitWidthProperty().bind(root.widthProperty());
        banner.fitHeightProperty().bind(root.heightProperty());
        StackPane cover = new StackPane(banner);
        cover.getStyleClass().add("nx-banner-bg");
        root.getChildren().add(cover);
        FadeTransition fade = new FadeTransition(Duration.millis(700), cover);
        fade.setDelay(Duration.millis(1300));
        fade.setFromValue(1);
        fade.setToValue(0);
        fade.setOnFinished(e -> root.getChildren().remove(cover));
        fade.play();
    }

    // TINTA LA BARRA DE TITULO EN OSCURO; REINTENTA POR SI EL HWND AUN NO EXISTE JUSTO TRAS show()
    private void applyDarkChrome(int attempt) {
        if (WindowChrome.applyDark(NAME) || attempt >= 5) return;
        PauseTransition retry = new PauseTransition(Duration.millis(120));
        retry.setOnFinished(e -> applyDarkChrome(attempt + 1));
        retry.play();
    }

    // NUMERO POSITIVO DE UNA VARIABLE DE SOPORTE; AUSENTE, INVALIDO O EN LA COPIA INSTALADA DEVUELVE fallback
    private static double envNumber(String var, double fallback) {
        try {
            String v = Installation.env(var);
            double value = v == null ? fallback : Double.parseDouble(v);
            return Double.isFinite(value) && value > 0 ? value : fallback;
        } catch (NumberFormatException ignored) {
            return fallback;
        }
    }

    // SMOKE TEST / SOPORTE: NEXUS_SHOT CAPTURA LA ESCENA A PNG Y SALE (VALIDA EL RENDER, INCLUIDO EL .exe NATIVO)
    private void maybeSnapshot(Scene scene) {
        String target = Installation.env("NEXUS_SHOT");
        if (target == null || target.isBlank()) return;

        PauseTransition wait = new PauseTransition(Duration.millis(envNumber("NEXUS_SHOT_MS", 1600)));
        wait.setOnFinished(e -> {
            try {
                WritableImage img = scene.snapshot(null);
                SceneCapture.write(img, Path.of(target));
                LOGGER.info(IT, "Scene snapshot written to {}", target);
            } catch (Throwable ex) {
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
