package mx.nexus.diagnosis;

import mx.nexus.diagnosis.component.DeviceOverrides;
import mx.nexus.diagnosis.component.NetConfig;
import mx.nexus.diagnosis.helper.Helper;
import mx.nexus.diagnosis.boot.CrashReporter;
import mx.nexus.diagnosis.boot.CrashReporter.Folder;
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
import mx.nexus.diagnosis.nativebridge.Tray;
import mx.nexus.diagnosis.support.Threads;
import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.net.BindException;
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
import javafx.scene.image.PixelFormat;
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

import static mx.nexus.diagnosis.config.NexusConfig.BACKGROUND;

/**
 * Aplicación y arranque de Nexus, el lanzador prepara los informes antes de cargar JavaFX.
 * El mismo binario puede ejecutar el helper elevado en lugar de la interfaz.
 */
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
    // CARACTERES PROHIBIDOS EN WINDOWS: LOG4J NO PUEDE CREAR ESTA CARPETA Y SOLO ESCRIBE EN CONSOLA
    private static final String LOGS_UNAVAILABLE = "<protected log folder unavailable>";
    private static final String TRAY_TIP = "NeXus Diagnosis";
    private DiagnosisController controller;
    private McpServer mcp;
    private Stage stage;
    // ICONO DE LA BANDEJA: EXISTE MIENTRAS ALGUNA OPCION DE SEGUNDO PLANO ESTE ACTIVA (SOLO HILO FX). SU TEXTO AVISA SI EL MCP FALLO
    private Tray tray;
    private String mcpTip = TRAY_TIP;

    /** Crea la aplicación JavaFX. */
    public NexusDiagnosis() {}

    /** Arranca el proceso como interfaz o como helper elevado según los argumentos. */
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
        LOGGER.info(IT, "{} starting - {} {} on {}, elevated={} ({})", NAME, System.getProperty("os.name"), System.getProperty("os.arch"),
                Runtime.version(), Privilege.elevated(), Privilege.type());
        if (!Privilege.available()) LOGGER.warn(IT, "token privilege bindings are unavailable");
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
            // SIN CARPETA SEGURA LA RUTA ES INVALIDA A PROPOSITO: LOG4J DEGRADA A CONSOLA Y NUNCA ESCRIBE EN EL CWD
            String folder = LOGS_UNAVAILABLE;
            try { folder = CrashReporter.folder(helper ? Folder.HELPER : Folder.LOGS).toString(); } catch (IllegalStateException unavailable) { /* QUEDA EN NOTES */ }
            System.setProperty("nexus.logdir", folder);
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
        this.stage = stage;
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

        // SOLO LA INTERFAZ CARGA Y GUARDA settings.toml. LA CAPTURA DE VERIFICACION USA LOS VALORES DE CODIGO. SIN CARPETA
        // SEGURA LOS AJUSTES Y LOS TIPOS DE DISPOSITIVO QUEDAN EN MEMORIA
        if (!SMOKE) {
            try {
                Path config = CrashReporter.folder(Folder.CONFIG);
                NexusConfig.register(config);
                // TIPOS ELEGIDOS Y ORDEN MANUAL DE LOS DISPOSITIVOS EN devices.json, JUNTO A settings.toml
                DeviceOverrides.register(config);
            } catch (IllegalStateException unavailable) {
                LOGGER.error(IT, "Settings stay in memory for this session: {}", unavailable.getMessage());
            }
        }
        // EL INICIO DE SESION ARRANCA OCULTO EN EL MODO DE SEGUNDO PLANO. SIN NINGUNA OPCION ACTIVA NO HAY NADA QUE HACER
        boolean background = !SMOKE && List.of(raw).contains(InstanceGuard.BACKGROUND_ARG);
        if (background && !BACKGROUND.enabled()) {
            LOGGER.info(IT, "Background launch ignored: the persistent scanner and the background MCP are disabled");
            Platform.exit();
            return;
        }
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
        if (!SMOKE) {
            // CON SEGUNDO PLANO, CERRAR SOLO OCULTA. SALIR DE VERDAD ES "Salir" EN LA BANDEJA (O EL INSTALADOR)
            stage.setOnCloseRequest(event -> {
                if (!BACKGROUND.enabled()) return;
                event.consume();
                stage.hide();
            });
            // CUALQUIER CAMINO QUE MUESTRE U OCULTE LA VENTANA (BANDEJA, OTRA INSTANCIA, MCP) CAMBIA EL MODO DEL DIAGNOSTICO
            stage.showingProperty().addListener((observable, was, showing) -> {
                if (showing) {
                    controller.foreground();
                    applyDarkChrome(0);
                } else controller.background();
            });
        }
        if (SMOKE) Platform.setImplicitExit(false);
        else if (background) {
            // SIN VENTANA VISIBLE DESDE EL INICIO: JAVAFX NO DEBE CERRARSE POR NO TENER NINGUNA
            Platform.setImplicitExit(false);
            controller.background();
        } else {
            intro(root);
            stage.show();
        }
        controller.start();
        if (!SMOKE) InstanceGuard.listen(() -> Platform.runLater(this::reveal), () -> Platform.runLater(() -> {
            LOGGER.info(IT, "Closing on request of the installer");
            Platform.exit();
        }));
        if (!SMOKE) controller.startDeepDiagnosis();
        LOGGER.info(IT, background ? "UI ready in the background" : "UI ready");

        if (!SMOKE) {
            String failure = null;
            try {
                mcp = McpServer.open(controller);
                LOGGER.info(IT, "MCP ready at {}; every agent needs the user's approval", mcp.url());
            } catch (Exception unavailable) {
                LOGGER.error(IT, "MCP could not start on port {}", McpServer.PORT, unavailable);
                // OTRO PROGRAMA EN EL PUERTO PODRIA HACERSE PASAR POR NEXUS ANTE LOS AGENTES: EL AVISO LO DICE SIN RODEOS
                failure = unavailable instanceof BindException ? "Otro programa ocupa el puerto " + McpServer.PORT + ": los agentes de IA "
                        + "no hablan con NeXus. No les des datos ni permisos y reinicia NeXus cuando se libere."
                        : "No se pudo abrir el MCP: " + unavailable.getMessage();
            }
            McpServer server = mcp;
            controller.mcp(server == null ? null : server::revokeAll, failure);
            mcpTip = failure == null ? TRAY_TIP : TRAY_TIP + " · MCP no disponible";
            controller.backgroundAction(this::backgroundChanged);
            // AL ARRANCAR LA TAREA DE INICIO DE SESION SOLO PUEDE BORRARSE: CREARLA EXIGE UN CAMBIO DEL USUARIO EN LA VENTANA
            backgroundChanged(false);
        }
        maybeSnapshot(scene);
    }

    // CIERRE DETERMINISTA EN UN SOLO CAMINO: ESCUCHA DE INSTANCIA, BANDEJA, MCP, DIAGNOSTICO Y AL FINAL LOS HILOS
    // COMPARTIDOS, CADA UNO CON SU ESPERA ACOTADA
    @Override
    public void stop() {
        InstanceGuard.close();
        if (tray != null) tray.close();
        tray = null;
        if (mcp != null) mcp.close();
        if (controller != null) controller.close();
        Threads.close(1_000);
    }

    // MUESTRA LA VENTANA (BANDEJA U OTRA INSTANCIA) Y EL OYENTE DE showing RESTAURA EL DIAGNOSTICO COMPLETO
    private void reveal() {
        stage.setIconified(false);
        stage.show();
        stage.toFront();
        stage.requestFocus();
    }

    // HILO FX: LA BANDEJA Y EL CIERRE IMPLICITO SIGUEN A LAS OPCIONES DE SEGUNDO PLANO. LA TAREA DE INICIO SOLO SE CREA SI user
    // (EL USUARIO LAS CAMBIO EN LA VENTANA DURANTE ESTA SESION) Y SE BORRA SIEMPRE QUE ESTEN APAGADAS
    private void backgroundChanged(boolean user) {
        boolean enabled = BACKGROUND.enabled();
        // OCULTA, LA VENTANA SIGUE EL MODO NUEVO. SIN OPCIONES DE SEGUNDO PLANO YA NO HABRIA COMO VOLVER A ELLA, ASI QUE SE
        // MUESTRA ANTES DE REACTIVAR EL CIERRE IMPLICITO (SIN NINGUNA VENTANA VISIBLE JAVAFX TERMINARIA AL INSTANTE)
        if (!stage.isShowing()) {
            if (enabled) controller.background();
            else reveal();
        }
        Platform.setImplicitExit(!enabled);
        if (enabled && tray == null) {
            tray = Tray.open(mcpTip, NexusDiagnosis::trayPixels, () -> Platform.runLater(this::reveal),
                    mcp == null ? null : () -> Platform.runLater(controller::revokeMcp), () -> Platform.runLater(() -> {
                        LOGGER.info(IT, "Closing from the notification area");
                        Platform.exit();
                    }));
            if (tray == null) LOGGER.warn(IT, "Notification area icon unavailable, reopen NeXus by running it again");
        } else if (!enabled && tray != null) {
            tray.close();
            tray = null;
        }
        controller.autostart(user);
    }

    // PIXELES ARGB DEL ICONO EMPAQUETADO AL LADO QUE PIDE WINDOWS, CENTRADOS SI LA IMAGEN NO ES CUADRADA
    private static int[] trayPixels(int side) {
        URL icon = NexusDiagnosis.class.getResource(ICON);
        if (icon == null) throw new IllegalStateException("Missing bundled application icon: " + ICON);
        Image image = new Image(icon.toExternalForm(), side, side, true, true);
        if (image.isError()) throw new IllegalStateException("Cannot load bundled application icon", image.getException());
        int width = Math.min(side, (int) image.getWidth()), height = Math.min(side, (int) image.getHeight());
        int[] pixels = new int[side * side];
        image.getPixelReader().getPixels(0, 0, width, height, PixelFormat.getIntArgbInstance(), pixels,
                (side - height) / 2 * side + (side - width) / 2, side);
        return pixels;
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
    /** Descriptores FFM puros, separados para que ForeignFeature los lea sin disparar la carga de la DLL. */
    public static final class Desc {
        public static final FunctionDescriptor GET_CMDLINE = FunctionDescriptor.of(ValueLayout.ADDRESS);

        private Desc() {}
    }

}
