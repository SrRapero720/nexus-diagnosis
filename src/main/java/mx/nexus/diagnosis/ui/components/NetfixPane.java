package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.NetfixResult;
import mx.nexus.diagnosis.data.State;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import static mx.nexus.diagnosis.ui.components.Components.*;

/** Tarjeta Netfix: elige las reparaciones de red, las entrega al controlador y muestra el resultado de cada paso. */
public final class NetfixPane {
    private final VBox node;
    private final ToggleSwitch dns, neighbors, winsock;
    private final VBox steps;
    private final Button run = button("Ejecutar", I_TOOLS, true);
    private Consumer<Plan> action = plan -> {};
    private boolean running;

    /** Arma la tarjeta con DNS y Winsock encendidos y la caché ARP apagada. */
    public NetfixPane() {
        FxmlView view = new FxmlView("/ui/components/tools-netfix.fxml");
        this.dns = view.node("dns");
        this.neighbors = view.node("neighbors");
        this.winsock = view.node("winsock");
        tip(this.dns, "Borra las respuestas DNS guardadas por Windows");
        tip(this.neighbors, "Borra la tabla ARP/NDP de cada adaptador activo");
        tip(this.winsock, "netsh winsock reset: requiere reiniciar el equipo");
        this.steps = view.node("steps");
        this.run.setId("netfix-run");
        this.run.setOnAction(event -> {
            Plan plan = this.plan();
            if (!this.running && plan.any()) this.action.accept(plan);
        });
        view.<HBox>node("actions").getChildren().add(this.run);
        for (final ToggleSwitch option: List.of(this.dns, this.neighbors, this.winsock))
            option.selectedProperty().addListener((observable, before, on) -> this.enable());
        this.node = info(card(view.root(), I_TOOLS, "Netfix", null, null), "Repara la red de Windows: vacía la caché DNS y la"
                + " tabla de vecinos y restablece Winsock (netsh winsock reset). Restablecer Winsock pide reiniciar el equipo.");
        this.node.setId("tools-netfix");
    }

    /** Nodo de la tarjeta. */
    public VBox node() {
        return this.node;
    }

    /** Fija quién confirma y ejecuta la reparación elegida fuera del hilo de JavaFX. */
    public void action(Consumer<Plan> action) {
        this.action = action == null ? plan -> {} : action;
    }

    /** Marca la reparación en curso: bloquea las opciones y avisa en el botón. */
    public void running(boolean on) {
        this.running = on;
        this.run.setText(on ? "Ejecutando…" : "Ejecutar");
        for (final ToggleSwitch option: List.of(this.dns, this.neighbors, this.winsock)) option.setDisable(on);
        if (on) this.steps.getChildren().setAll(infoBox(State.NEUTRAL, "Aplicando las reparaciones elegidas…"));
        this.enable();
    }

    /** Muestra el resultado de cada paso y, si Winsock se restableció, el aviso de reinicio. */
    public void result(NetfixResult result) {
        this.running(false);
        List<Node> lines = new ArrayList<>(result.steps().size() + 1);
        for (final NetfixResult.Step step: result.steps()) {
            Label name = styled(step.name(), "nx-netfix-step");
            Label message = colored(step.message(), SCALE_TAG, Tone.MUTED);
            message.setWrapText(true);
            message.setMinHeight(Region.USE_PREF_SIZE);
            VBox text = new VBox(1, name, message);
            text.setMinWidth(0);
            HBox.setHgrow(text, Priority.ALWAYS);
            HBox line = new HBox(10, statusIcon(step.ok() ? State.GOOD : State.BAD, step.ok() ? "Completado" : "Falló", 14), text);
            line.setAlignment(Pos.TOP_LEFT);
            lines.add(line);
        }
        if (result.rebootRequired()) lines.add(infoBox(State.AMBER, "Reinicia el equipo para terminar de restablecer Winsock."));
        if (result.steps().isEmpty()) lines.add(infoBox(State.NEUTRAL, "No se eligió ninguna reparación."));
        this.steps.getChildren().setAll(lines);
    }

    private Plan plan() {
        return new Plan(this.dns.isSelected(), this.neighbors.isSelected(), this.winsock.isSelected());
    }

    private void enable() {
        this.run.setDisable(this.running || !this.plan().any());
    }

    /**
     * Reparaciones elegidas.
     *
     * @param dns vaciar la caché del resolvedor DNS
     * @param neighbors vaciar la tabla ARP/NDP de cada adaptador activo
     * @param winsock restablecer el catálogo de Winsock (requiere reiniciar)
     */
    public record Plan(boolean dns, boolean neighbors, boolean winsock) {
        /** Verdadero si hay al menos una reparación elegida. */
        public boolean any() {
            return this.dns || this.neighbors || this.winsock;
        }

        /** Describe en español lo que cambia cada reparación elegida, para confirmarla. */
        public List<String> effects() {
            List<String> effects = new ArrayList<>(3);
            if (this.dns) effects.add("Vacía la caché DNS de Windows: cada nombre se vuelve a consultar al usarlo.");
            if (this.neighbors) effects.add("Vacía la tabla ARP/NDP de cada adaptador activo: los equipos locales pueden tardar un"
                    + " segundo en responder.");
            if (this.winsock) effects.add("Restablece el catálogo de Winsock: quita proveedores de red de terceros (LSP) y necesita"
                    + " reiniciar el equipo.");
            return List.copyOf(effects);
        }
    }
}
