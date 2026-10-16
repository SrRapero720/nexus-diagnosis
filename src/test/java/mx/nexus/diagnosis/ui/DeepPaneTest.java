package mx.nexus.diagnosis.ui;

import mx.nexus.diagnosis.component.DeepDiagnosis;
import mx.nexus.diagnosis.component.Interference;
import mx.nexus.diagnosis.data.State;
import mx.nexus.diagnosis.nativebridge.BridgeAudit;
import mx.nexus.diagnosis.nativebridge.Etw;
import mx.nexus.diagnosis.nativebridge.NetServices;
import mx.nexus.diagnosis.nativebridge.RootStore;
import mx.nexus.diagnosis.nativebridge.Wfp;
import mx.nexus.diagnosis.ui.components.DeepPane;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseButton;
import javafx.scene.input.MouseEvent;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static mx.nexus.diagnosis.ui.components.Components.*;
import static org.junit.jupiter.api.Assertions.*;

class DeepPaneTest {
    private static final List<String> IDS = List.of("deep-engine", "deep-bridge", "deep-filters", "deep-etw-sample", "deep-etw-events",
            "deep-services", "deep-roots");
    private static final List<String> FRESH = List.of("Motor WFP: Sin ejecutar", "Puente / reenvío: Sin verificar", "Filtros WFP: Sin datos",
            "Muestra ETW: Sin datos", "Eventos ETW: Sin datos", "Servicios de red: —", "Almacén de raíces: Sin auditoría");

    @BeforeAll
    static void startFx() {
        try { Platform.startup(() -> {}); } catch (IllegalStateException ignored) {}
    }

    @Test
    void freshCardHasSevenNeutralBadgesInTwoRowsAndCollapsesProgress() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            for (int i = 0; i < IDS.size(); i++) {
                Node badge = fixture.root().lookup("#" + IDS.get(i));
                assertNotNull(badge, IDS.get(i));
                assertEquals(FRESH.get(i), text(fixture, IDS.get(i)));
                assertTrue(badge.getStyleClass().containsAll(List.of("nx-clickable", "nx-state-neutral")));
                assertTrue(badge.isFocusTraversable());
                assertTrue(badge.getAccessibleText().endsWith(DETAIL_HINT));
            }
            assertEquals(IDS.subList(0, 5), ((FlowPane) fixture.root().lookup("#probe")).getChildren().stream().map(Node::getId).toList());
            assertEquals(IDS.subList(5, 7), ((FlowPane) fixture.root().lookup("#system")).getChildren().stream().map(Node::getId).toList());
            assertTrue(fixture.root().lookupAll(".nx-key").isEmpty());
            assertTrue(fixture.pane().node().getStyleClass().contains("nx-box-neutral"));
            assertFalse(fixture.pane().progress().isManaged());
            fixture.pane().progress().setText("Sonda en curso");
            assertTrue(fixture.pane().progress().isVisible());
            assertTrue(fixture.pane().progress().isManaged());
            for (Notice notice: fixture.notices().values()) {
                assertEquals(State.NEUTRAL, notice.state());
                assertFalse(notice.measured());
            }
            for (String id: IDS) assertFalse(VpnUiTest.texts(open(fixture, id).body()).isEmpty());
            return null;
        });
    }

    @Test
    void bridgeRiskEscalatesCardAndKeepsItsEvidenceInTheDetail() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            fixture.pane().updateDeep(bridgeRisk());
            assertEquals("Puente / reenvío: Puente Ethernet + Wi-Fi", text(fixture, "deep-bridge"));
            assertTrue(fixture.root().lookup("#deep-bridge").getStyleClass().contains("nx-state-bad"));
            assertEquals("Motor WFP: Abierto", text(fixture, "deep-engine"));
            assertTrue(fixture.root().lookup("#deep-engine").getStyleClass().contains("nx-state-good"));
            assertTrue(fixture.pane().node().getStyleClass().contains("nx-box-bad"));
            assertEquals(new Notice("Diagnóstico profundo", State.BAD, true, fixture.pane().node()), fixture.notices().get("deep"));
            Detail detail = open(fixture, "deep-bridge");
            assertEquals("Puente / reenvío", detail.title());
            assertEquals(I_UNLOCK, detail.glyph());
            assertEquals("Resultado de la sonda con permisos de administrador", detail.subtitle());
            assertEquals(620, detail.width());
            assertEquals(480, detail.height());
            assertTrue(VpnUiTest.texts(detail.body()).containsAll(List.of("Evidencia", "Ethernet=Ethernet [if=7]",
                    "Wi-Fi=Wi-Fi [if=8]", "puente={bridge}", "Puente de Windows presente con Ethernet y Wi-Fi activos")));
            return null;
        });
    }

    @Test
    void systemBadgesUpdateNoticesAndIgnoreNullInterference() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            fixture.pane().updateInterference(new Interference(null, suspicious(), null, services(1), null), false);
            Node services = fixture.root().lookup("#deep-services"), roots = fixture.root().lookup("#deep-roots");
            assertEquals("Servicios de red: 3/4", text(fixture, "deep-services"));
            assertEquals("Almacén de raíces: 1 sospechosa", text(fixture, "deep-roots"));
            assertTrue(services.getStyleClass().contains("nx-state-bad"));
            assertTrue(roots.getStyleClass().contains("nx-state-bad"));
            assertEquals(new Notice("Servicios de red", State.BAD, true, services), fixture.notices().get("services"));
            assertEquals(new Notice("Almacén de raíces", State.BAD, true, roots), fixture.notices().get("roots"));
            assertTrue(roots.getAccessibleText().contains("LM=10 CU=2 · fuera=1 · sospechosas=1 · usuario=0 · caducadas=0"));
            Map<String, Notice> before = Map.copyOf(fixture.notices());
            fixture.pane().updateInterference(null, true);
            assertEquals(before, fixture.notices());
            assertEquals("Servicios de red: 3/4", text(fixture, "deep-services"));
            assertEquals("Almacén de raíces: 1 sospechosa", text(fixture, "deep-roots"));
            fixture.pane().updateInterference(new Interference(null, clean(), null, services(4), null), false);
            assertSame(roots, fixture.root().lookup("#deep-roots"));
            assertSame(services, fixture.root().lookup("#deep-services"));
            assertEquals("Almacén de raíces: Limpio", text(fixture, "deep-roots"));
            assertTrue(roots.getStyleClass().contains("nx-state-good"));
            assertTrue(fixture.pane().node().getStyleClass().contains("nx-box-good"));
            return null;
        });
    }

    @Test
    void mouseEnterAndSpaceOpenFreshServiceDetailsAndConsumeActivationKeys() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            fixture.pane().updateInterference(new Interference(null, null, null, services(1), null), false);
            Detail first = open(fixture, "deep-services");
            assertEquals("Servicios de red", first.title());
            assertEquals(I_HEART, first.glyph());
            assertEquals("Estado de los servicios de red de Windows", first.subtitle());
            assertEquals(620, first.width());
            assertEquals(520, first.height());
            assertTrue(VpnUiTest.texts(first.body()).containsAll(List.of("BFE", "Motor de filtrado de base · Detenido · Automático")));
            VBox body = (VBox) ((ScrollPane) first.body()).getContent();
            assertTrue(body.getChildren().get(1).lookupAll(".label").stream().map(Label.class::cast).anyMatch(label -> "BFE".equals(label.getText())));
            assertTrue(VpnUiTest.texts(first.body()).stream().anyMatch(value -> value.contains("plataforma de filtrado WFP está caída")));
            fixture.pane().updateInterference(new Interference(null, null, null, services(4), null), false);
            List<KeyCode> bubbled = new ArrayList<>();
            fixture.root().addEventHandler(KeyEvent.KEY_PRESSED, event -> bubbled.add(event.getCode()));
            Node badge = fixture.root().lookup("#deep-services");
            for (KeyCode key: List.of(KeyCode.ENTER, KeyCode.SPACE)) {
                int count = fixture.details().size();
                badge.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", key, false, false, false, false));
                assertEquals(count + 1, fixture.details().size());
                Detail latest = fixture.details().getLast();
                assertEquals("Servicios de red", latest.title());
                assertNotSame(first.body(), latest.body());
                assertTrue(VpnUiTest.texts(latest.body()).contains("Motor de filtrado de base · En ejecución · Automático"));
                assertFalse(VpnUiTest.texts(latest.body()).contains("Motor de filtrado de base · Detenido · Automático"));
            }
            assertTrue(bubbled.isEmpty());
            int count = fixture.details().size();
            badge.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.A, false, false, false, false));
            assertEquals(count, fixture.details().size());
            assertEquals(List.of(KeyCode.A), bubbled);
            return null;
        });
    }

    @Test
    void rootDetailsIncludeUserAndSuspiciousCertificatesWithCopyableIdentity() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            RootStore.RootCert certificate = certificate();
            fixture.pane().updateInterference(new Interference(null, new RootStore.Audit(10, 2, List.of(certificate), List.of(certificate),
                    List.of(certificate), List.of(certificate), 0), null, List.of(), null), false);
            assertEquals("Almacén de raíces: 1 del usuario", text(fixture, "deep-roots"));
            Detail detail = open(fixture, "deep-roots");
            assertEquals("Almacén de raíces", detail.title());
            assertEquals(I_CERT, detail.glyph());
            assertEquals("Auditoría ROOT de LocalMachine y CurrentUser", detail.subtitle());
            assertEquals(760, detail.width());
            assertEquals(650, detail.height());
            List<String> labels = VpnUiTest.texts(detail.body());
            assertTrue(labels.containsAll(List.of("Conteos", "Instaladas por el usuario", "Certificados sospechosos", "Test Root",
                    "ROOT · CurrentUser", certificate.subject(), certificate.issuer(), certificate.thumbprint(), certificate.spki())));
            assertEquals(2, labels.stream().filter("Test Root"::equals).count());
            assertEquals(8, ((ScrollPane) detail.body()).getContent().lookupAll(".nx-copy").size());
            fixture.pane().updateInterference(new Interference(null, clean(), null, List.of(), null), false);
            assertTrue(VpnUiTest.texts(open(fixture, "deep-roots").body()).containsAll(List.of("Ninguna", "No se detectaron certificados sospechosos.")));
            return null;
        });
    }

    @Test
    void nullDeepResultResetsOnlyProbeBadgesAndPreservesSystemSeverity() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            fixture.pane().updateDeep(bridgeRisk());
            fixture.pane().updateInterference(new Interference(null, suspicious(), null, services(4), null), false);
            fixture.pane().updateDeep(null);
            for (int i = 0; i < 5; i++) {
                assertEquals(FRESH.get(i), text(fixture, IDS.get(i)));
                assertTrue(fixture.root().lookup("#" + IDS.get(i)).getStyleClass().contains("nx-state-neutral"));
            }
            assertEquals(new Notice("Diagnóstico profundo", State.NEUTRAL, false, fixture.pane().node()), fixture.notices().get("deep"));
            assertTrue(fixture.pane().node().getStyleClass().contains("nx-box-bad"));
            assertTrue(VpnUiTest.texts(open(fixture, "deep-bridge").body()).contains("El puente y el reenvío de red aún no se han verificado."));
            fixture.pane().updateInterference(new Interference(null, null, null, null, null), false);
            assertTrue(fixture.pane().node().getStyleClass().contains("nx-box-neutral"));
            return null;
        });
    }

    @Test
    void emptySystemDataClearsNoticesWithoutErasingProbeSeverity() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            fixture.pane().updateDeep(bridgeRisk());
            fixture.pane().updateInterference(new Interference(null, suspicious(), null, services(1), null), false);
            fixture.pane().updateInterference(new Interference(null, null, null, List.of(), null), false);
            assertEquals("Servicios de red: —", text(fixture, "deep-services"));
            assertEquals("Almacén de raíces: Sin auditoría", text(fixture, "deep-roots"));
            for (String id: List.of("services", "roots")) {
                assertEquals(State.NEUTRAL, fixture.notices().get(id).state());
                assertFalse(fixture.notices().get(id).measured());
                assertSame(fixture.root().lookup("#deep-" + id), fixture.notices().get(id).target());
            }
            assertTrue(fixture.pane().node().getStyleClass().contains("nx-box-bad"));
            assertTrue(VpnUiTest.texts(open(fixture, "deep-roots").body()).contains("Auditoría de raíces pendiente"));
            return null;
        });
    }

    @Test
    void stoppedWifiServiceIsExcludedWithoutWifiAndReevaluatedWhenWifiAppears() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            List<NetServices.Service> services = List.of(new NetServices.Service("BFE", "Motor de filtrado de base", 4, 2),
                    new NetServices.Service("WlanSvc", "Configuración automática de WLAN", 1, 2));
            Interference interference = new Interference(null, null, null, services, null);
            fixture.pane().updateInterference(interference, false);
            assertEquals("Servicios de red: 2/2", text(fixture, "deep-services"));
            assertEquals(State.GOOD, fixture.notices().get("services").state());
            assertTrue(VpnUiTest.texts(open(fixture, "deep-services").body()).stream().anyMatch(value -> value.contains("no cuenta como falla")));
            fixture.pane().updateInterference(interference, true);
            assertEquals("Servicios de red: 1/2", text(fixture, "deep-services"));
            assertEquals(State.AMBER, fixture.notices().get("services").state());
            assertFalse(VpnUiTest.texts(open(fixture, "deep-services").body()).stream().anyMatch(value -> value.contains("no cuenta como falla")));
            return null;
        });
    }

    @Test
    void probeDetailsExposeFilterProvidersSampleLossAndEventHistogram() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            Wfp.FilterSummary filters = new Wfp.FilterSummary(true, 0, 25, 4, true, List.of(new Wfp.ProviderBlock("Test provider", 4)), 3);
            Etw.Sample sample = new Etw.Sample(true, true, 0, 3050, 8, 6, 2, 1);
            Etw.Events events = new Etw.Events(true, 0, 3050, 90, List.of(new Etw.IdCount(42, 12)), true, 40, 20, 10, 8);
            fixture.pane().updateDeep(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0, filters, sample, events, null, null));
            assertEquals("Filtros WFP: 4 de 25 bloquean", text(fixture, "deep-filters"));
            assertEquals("Muestra ETW: 3050 ms · 2 perdidos", text(fixture, "deep-etw-sample"));
            assertEquals("Eventos ETW: 40 retr · 20/10 RST · 8 fallos", text(fixture, "deep-etw-events"));
            assertEquals(State.BAD, fixture.notices().get("deep").state());
            assertTrue(VpnUiTest.texts(open(fixture, "deep-engine").body()).containsAll(List.of("Estado", "Correcto", "Motor WFP", "Abierto", "Código Win32", "0")));
            assertTrue(VpnUiTest.texts(open(fixture, "deep-filters").body()).containsAll(List.of("Filtros ALE", "25", "Bloqueos", "4", "Tope alcanzado",
                    "Sí", "Proveedores", "Test provider", "4 bloqueos", "… y 2 más")));
            assertTrue(VpnUiTest.texts(open(fixture, "deep-etw-sample").body()).containsAll(List.of("Sesión", "Iniciada", "Proveedor TCPIP", "Enlazado",
                    "3050 ms", "Búferes", "6 escritos de 8", "Eventos perdidos", "2", "Perdidos en tiempo real", "1")));
            List<String> eventLabels = VpnUiTest.texts(open(fixture, "deep-etw-events").body());
            assertTrue(eventLabels.containsAll(List.of("Consumidor", "Iniciado", "Eventos vistos", "90", "Mapeo", "Sí", "Histograma", "ID 42", "12")));
            assertTrue(eventLabels.stream().anyMatch(value -> value.contains("10 retransmisiones") && value.contains("desde 40")
                    && value.contains("5 RST entrantes") && value.contains("desde 20") && value.contains("10 RST salientes")
                    && value.contains("2 fallos de conexión") && value.contains("desde 8")));
            return null;
        });
    }

    @Test
    void deniedFailedEmptyAndUnmappedProbesHaveDistinctBadges() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            fixture.pane().updateDeep(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.REQUIRES_ELEVATION, false, 5,
                    new Wfp.FilterSummary(false, 5, 0, 0, false, List.of(), 0),
                    new Etw.Sample(false, false, 5, 0, 0, 0, 0, 0),
                    new Etw.Events(false, 5, 0, 0, List.of(), false, 0, 0, 0, 0), null, null));
            for (String id: List.of("deep-engine", "deep-filters", "deep-etw-sample", "deep-etw-events"))
                assertTrue(text(fixture, id).endsWith(": Sin permisos"), id);
            assertTrue(VpnUiTest.texts(open(fixture, "deep-engine").body()).containsAll(List.of("Requiere permisos de administrador", "No abierto", "5")));
            fixture.pane().updateDeep(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.FAILED, false, 87,
                    new Wfp.FilterSummary(true, 87, 0, 0, false, List.of(), 0), null,
                    new Etw.Events(true, 0, 3000, 10, List.of(), false, 0, 0, 0, 0), null, null));
            assertEquals("Motor WFP: Falló", text(fixture, "deep-engine"));
            assertEquals("Filtros WFP: Sin lectura", text(fixture, "deep-filters"));
            assertEquals("Eventos ETW: Sin mapeo", text(fixture, "deep-etw-events"));
            fixture.pane().updateDeep(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0,
                    new Wfp.FilterSummary(true, 0, 0, 0, false, List.of(), 0), null, null, null, null));
            assertEquals("Filtros WFP: Ninguno", text(fixture, "deep-filters"));
            assertTrue(fixture.pane().node().getStyleClass().contains("nx-box-good"));
            return null;
        });
    }

    @Test
    void bridgeVerdictsAndPluralRootFindingsUseCompactValues() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            Map<BridgeAudit.Verdict, String> values = Map.of(BridgeAudit.Verdict.CLEAN, "No", BridgeAudit.Verdict.DUAL_NO_RELAY, "Doble enlace",
                    BridgeAudit.Verdict.BRIDGE_PRESENT, "Puente activo", BridgeAudit.Verdict.BRIDGE_RISK, "Puente Ethernet + Wi-Fi",
                    BridgeAudit.Verdict.ROUTING_ACTIVE, "Reenvío / ICS", BridgeAudit.Verdict.UNKNOWN, "Incompleto");
            for (var entry: values.entrySet()) {
                BridgeAudit.Audit audit = new BridgeAudit.Audit(entry.getKey(), false, false, false, false, false, false, false, false, false,
                        List.of(), List.of(), List.of(), List.of(), List.of(), "");
                fixture.pane().updateDeep(new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0, null, null, null, null, audit));
                assertEquals("Puente / reenvío: " + entry.getValue(), text(fixture, "deep-bridge"));
            }
            RootStore.RootCert certificate = certificate();
            fixture.pane().updateInterference(new Interference(null, new RootStore.Audit(10, 2, List.of(certificate), List.of(), List.of(),
                    List.of(certificate, certificate), 0), null, List.of(), null), false);
            assertEquals("Almacén de raíces: 2 sospechosas", text(fixture, "deep-roots"));
            return null;
        });
    }

    @Test
    void badgesWrapInsideNarrowCards() throws Exception {
        fx(() -> {
            Fixture fixture = fixture();
            fixture.pane().updateDeep(bridgeRisk());
            fixture.pane().updateInterference(new Interference(null, suspicious(), null, services(1), null), false);
            for (int width: List.of(1100, 560, 426)) {
                fixture.root().getScene().setRoot(new StackPane());
                Scene scene = ThemeTest.scene(fixture.root(), width, 800);
                for (String id: IDS) {
                    Region badge = (Region) fixture.root().lookup("#" + id);
                    assertTrue(badge.getBoundsInParent().getMaxX() <= ((Region) badge.getParent()).getWidth() + 1, id + " at " + width);
                    Label value = (Label) badge.lookup(".nx-verdict-val");
                    assertTrue(value.getWidth() + 1 >= value.prefWidth(-1), id + " text at " + width);
                }
                ThemeTest.snapshot(scene, "deep-badges-" + width);
            }
            return null;
        });
    }

    private static Fixture fixture() {
        Map<String, Notice> notices = new LinkedHashMap<>();
        List<Detail> details = new ArrayList<>();
        DeepPane pane = new DeepPane((id, title, state, measured, target) -> notices.put(id, new Notice(title, state, measured, target)));
        pane.detailAction(details::add);
        StackPane root = new StackPane(pane.node());
        ThemeTest.scene(root, 1100, 800);
        return new Fixture(pane, root, notices, details);
    }

    private static String text(Fixture fixture, String id) {
        return ((Label) fixture.root().lookup("#" + id).lookup(".nx-verdict-val")).getText();
    }

    private static Detail open(Fixture fixture, String id) {
        int before = fixture.details().size();
        fixture.root().lookup("#" + id).fireEvent(new MouseEvent(MouseEvent.MOUSE_CLICKED, 0, 0, 0, 0, MouseButton.PRIMARY, 1,
                false, false, false, false, false, false, false, false, false, true, null));
        assertEquals(before + 1, fixture.details().size(), id);
        return fixture.details().getLast();
    }

    private static DeepDiagnosis.DeepResult bridgeRisk() {
        BridgeAudit.Audit bridge = new BridgeAudit.Audit(BridgeAudit.Verdict.BRIDGE_RISK,
                true, true, true, true, true, true, false, true, false,
                List.of("Ethernet"), List.of("Wi-Fi"), List.of("{bridge}"), List.of(), List.of(),
                "Puente de Windows presente con Ethernet y Wi-Fi activos · Ethernet=Ethernet [if=7]"
                        + " · Wi-Fi=Wi-Fi [if=8] · puente={bridge}");
        return new DeepDiagnosis.DeepResult(DeepDiagnosis.State.OK, true, 0, null, null, null, null, bridge);
    }

    private static List<NetServices.Service> services(int bfeState) {
        return List.of(new NetServices.Service("Dhcp", "Cliente DHCP", 4, 2), new NetServices.Service("Dnscache", "Cliente DNS", 4, 2),
                new NetServices.Service("BFE", "Motor de filtrado de base", bfeState, 2), new NetServices.Service("NlaSvc", "Ubicación de red", 4, 2));
    }

    private static RootStore.RootCert certificate() {
        return new RootStore.RootCert("CurrentUser", "CN=Test Root,O=Nexus", "CN=Test Issuer,O=Nexus", "0123456789ABCDEF",
                Instant.parse("2020-01-01T12:00:00Z"), Instant.parse("2100-01-01T12:00:00Z"), false, "test-spki-sha256");
    }

    private static RootStore.Audit suspicious() {
        RootStore.RootCert certificate = certificate();
        return new RootStore.Audit(10, 2, List.of(certificate), List.of(), List.of(certificate), List.of(certificate), 0);
    }

    private static RootStore.Audit clean() {
        return new RootStore.Audit(10, 2, List.of(), List.of(), List.of(), List.of(), 0);
    }

    private static void fx(Callable<Void> action) throws Exception {
        FutureTask<Void> task = new FutureTask<>(action);
        Platform.runLater(task);
        task.get(30, TimeUnit.SECONDS);
    }

    private record Notice(String title, State state, boolean measured, Node target) {}
    private record Fixture(DeepPane pane, StackPane root, Map<String, Notice> notices, List<Detail> details) {}
}
