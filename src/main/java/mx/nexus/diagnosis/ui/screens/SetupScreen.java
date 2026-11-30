package mx.nexus.diagnosis.ui.screens;

import mx.nexus.diagnosis.NexusDiagnosis;
import mx.nexus.diagnosis.boot.Installation;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.ui.components.Components;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.geometry.Rectangle2D;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.stage.Stage;

import java.nio.file.Path;
import java.util.function.Consumer;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.NexusDiagnosis.VERSION;

/**
 * Ventana del instalador y del desinstalador. Instala o actualiza con el banner de NeXus Diagnosis y
 * desinstala en un diálogo compacto con el logo. El código de salida informa al Setup del resultado.
 */
public final class SetupScreen {
    public static final int DONE = 0, FAILED = 1, CANCELLED = 2;
    private static volatile int exit = CANCELLED;
    private final Stage stage;
    private final Path uninstaller;
    private final Label title = Components.styled("", "nx-value-title"), status = Components.styled("", "nx-sub");
    private final ProgressBar progress = new ProgressBar(0);
    private final Button cancel = Components.button("Cancelar", null, false);
    private final Button primary = Components.button("", null, true);
    private final CheckBox desktop = new CheckBox("Crear acceso directo en el escritorio");
    private final CheckBox open = new CheckBox("Abrir NeXus Diagnosis al terminar");
    private volatile boolean working;
    private int steps;

    /** Prepara la ventana; {@code uninstaller} es el desinstalador a conservar, o null para desinstalar. */
    public SetupScreen(Stage stage, Path uninstaller) {
        this.stage = stage;
        this.uninstaller = uninstaller;
    }

    /** Código de salida del proceso tras cerrar la ventana. */
    public static int exitCode() {
        return exit;
    }

    public void show() {
        boolean install = uninstaller != null;
        String installed = Installation.installedVersion();
        progress.setMaxWidth(Double.MAX_VALUE);
        progress.setVisible(false);
        status.setWrapText(true);
        HBox buttons = new HBox(10, cancel, primary);
        buttons.setAlignment(Pos.CENTER_RIGHT);
        VBox body;
        if (install) {
            // EL BANNER 16:9 TIENE MARGENES VACIOS: SE RECORTA A LA MARCA PARA NO OCUPAR MEDIA VENTANA
            ImageView banner = image("/ui/banner-diagnosis.png");
            banner.setViewport(new Rectangle2D(230, 240, 1440, 600));
            banner.setFitWidth(712);
            StackPane hero = new StackPane(banner);
            hero.getStyleClass().addAll("nx-banner-bg", "nx-hero");
            title.setText(installed == null ? "Instalar NeXus Diagnosis " + VERSION
                    : installed.equals(VERSION) ? "Reinstalar NeXus Diagnosis " + VERSION
                    : "Actualizar NeXus Diagnosis " + installed + " → " + VERSION);
            Label where = Components.styled("Se instalará en " + Installation.directory()
                    + " y abrirá con privilegios de administrador sin pedir UAC.", "nx-sub");
            where.setWrapText(true);
            desktop.setSelected(true);
            open.setSelected(true);
            primary.setText(installed == null ? "Instalar" : "Actualizar");
            body = new VBox(14, hero, title, where, desktop, open, progress, status, spacer(), buttons);
            stage.setTitle("Instalar NeXus Diagnosis");
        } else {
            // EL DIALOGO COMPACTO NO ADMITE EL BANNER: VA EL LOGO
            ImageView logo = image("/ui/logo.png");
            logo.setFitWidth(96);
            title.setText("Desinstalar NeXus Diagnosis" + (installed == null ? "" : " " + installed));
            Label what = Components.styled("Se quitarán la aplicación, su inicio sin UAC y sus accesos directos. La configuración "
                    + "de %APPDATA%\\nexus-diagnosis y los registros se conservan.", "nx-sub");
            what.setWrapText(true);
            VBox text = new VBox(8, title, what);
            HBox.setHgrow(text, Priority.ALWAYS);
            HBox header = new HBox(18, logo, text);
            header.setAlignment(Pos.CENTER_LEFT);
            primary.setText("Desinstalar");
            body = new VBox(14, header, progress, status, spacer(), buttons);
            stage.setTitle("Desinstalar NeXus Diagnosis");
        }
        body.setPadding(new Insets(24));
        body.getStyleClass().add("nx-page");
        Scene scene = new Scene(body, 760, install ? 640 : 300, Color.web(Components.SIDE));
        NexusDiagnosis.theme(scene);
        NexusDiagnosis.icons(stage);
        stage.setScene(scene);
        stage.setResizable(false);
        stage.setOnCloseRequest(e -> { if (working) e.consume(); });
        cancel.setOnAction(e -> finish(CANCELLED));
        primary.setOnAction(e -> run(install));
        stage.show();
        primary.requestFocus();
    }

    private void run(boolean install) {
        working = true;
        steps = 0;
        cancel.setDisable(true);
        primary.setDisable(true);
        desktop.setDisable(true);
        open.setDisable(true);
        progress.setVisible(true);
        int total = install ? 3 : 2;
        boolean shortcut = desktop.isSelected();
        Consumer<String> step = text -> Platform.runLater(() -> {
            status.setText(text);
            progress.setProgress(++steps / (double) (total + 1));
        });
        // EL INSTALADOR NO ARRANCA EL DIAGNOSTICO NI SU ORQUESTADOR: SU UNICO TRABAJO (COPIA, REGISTRO, TAREA PROGRAMADA)
        // BLOQUEA SEGUNDOS Y CORRE UNA SOLA VEZ, ASI QUE VA EN UN HILO PROPIO QUE TERMINA CON EL
        Threads.start("nexus-setup", () -> {
            try {
                if (install) Installation.install(uninstaller, shortcut, step);
                else Installation.uninstall(step);
                Platform.runLater(() -> completed(install));
            } catch (Exception failure) {
                LOGGER.error("Setup {} failed", install ? "install" : "uninstall", failure);
                Platform.runLater(() -> failed(failure.getMessage()));
            }
        });
    }

    private void completed(boolean install) {
        // EL CODIGO SE FIJA YA: CERRAR CON LA X TAMBIEN DEBE INFORMARLO AL Setup
        exit = DONE;
        working = false;
        progress.setProgress(1);
        status.setText(install ? "NeXus Diagnosis " + VERSION + " quedó instalado." : "NeXus Diagnosis se desinstaló.");
        cancel.setVisible(false);
        primary.setText("Finalizar");
        primary.setDisable(false);
        primary.setOnAction(e -> {
            if (install && open.isSelected() && !Installation.launch())
                LOGGER.warn("The installed application could not be opened through its elevated task");
            finish(DONE);
        });
    }

    private void failed(String reason) {
        exit = FAILED;
        working = false;
        progress.setVisible(false);
        status.setText("No se completó: " + (reason == null || reason.isBlank() ? "error desconocido." : reason));
        status.getStyleClass().add("nx-state-bad");
        cancel.setVisible(false);
        primary.setText("Cerrar");
        primary.setDisable(false);
        primary.setOnAction(e -> finish(FAILED));
    }

    private void finish(int code) {
        exit = code;
        stage.close();
        Platform.exit();
    }

    private static ImageView image(String resource) {
        var url = SetupScreen.class.getResource(resource);
        if (url == null) throw new IllegalStateException("Missing bundled setup image " + resource);
        ImageView view = new ImageView(new Image(url.toExternalForm()));
        view.setPreserveRatio(true);
        view.setSmooth(true);
        return view;
    }

    private static Region spacer() {
        Region region = new Region();
        VBox.setVgrow(region, Priority.ALWAYS);
        return region;
    }
}
