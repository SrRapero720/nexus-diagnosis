package mx.nexus.diagnosis.ui.components;

import mx.nexus.diagnosis.data.Computer;
import javafx.scene.layout.GridPane;

import static mx.nexus.diagnosis.ui.components.Components.*;

/**
 * Página Herramientas: el historial del escáner arriba a todo el ancho y debajo Netfix y el diagnóstico de impresoras,
 * en una rejilla que pasa a una columna en ventanas estrechas.
 */
public final class ToolsView {
    private final HistoryPane history = new HistoryPane();
    private final NetfixPane netfix = new NetfixPane();
    private final PrinterPane printer = new PrinterPane();
    // DESDE 1000 px: HISTORIAL EN LAS TRES COLUMNAS, NETFIX EN UNA E IMPRESORAS EN DOS. CUARTETO: COLUMNA, FILA, ANCHO Y ALTO
    private final ResponsiveGrid grid = ResponsiveGrid.cards(this.history.node(), this.netfix.node(), this.printer.node())
            .layout(1000, 3, 0, 0, 3, 1, 0, 1, 1, 1, 1, 1, 2, 1)
            .layout(0, 1);

    /** Arma la página con la disposición ancha hasta conocer el ancho real. */
    public ToolsView() {
        this.grid.reflow(1300);
    }

    /** Rejilla de tarjetas de la página. */
    public GridPane node() {
        return this.grid.node();
    }

    /** Tarjeta del historial del escáner persistente. */
    public HistoryPane history() {
        return this.history;
    }

    /** Tarjeta de reparaciones de red. */
    public NetfixPane netfix() {
        return this.netfix;
    }

    /** Tarjeta del diagnóstico de impresoras. */
    public PrinterPane printer() {
        return this.printer;
    }

    /** Reacomoda las tarjetas al ancho del viewport de la página. */
    public void reflow(double width) {
        this.grid.reflow(width);
    }

    /** Avisa si la página está a la vista: el historial se recarga al aparecer. */
    public void shown(boolean shown) {
        this.history.shown(shown);
    }

    /** Aplica una foto de red: renueva las IP candidatas del diagnóstico de impresoras. */
    public void network(Computer snapshot) {
        this.printer.network(snapshot);
    }
}
