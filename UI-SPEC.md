# Nexus UI

Nexus uses JavaFX 25, FXML and the existing dark Nexus palette. Naming and composition follow the functional approach of WaterUI's `../waterframes/UI-SPEC.md`; JavaFX owns layout, focus, input and accessibility.

## Organization

| Location | Responsibility |
| --- | --- |
| `NexusDiagnosis` | Application startup, stage, theme and shutdown |
| `NexusBootstrap` | Minimal classpath launcher and crash-report preparation before JavaFX loads |
| `ui/DiagnosisController` | Navigation, diagnostic scheduling, publication of results and protected network actions |
| `ui/screens` | Dashboard and Nexus client/orchestrator screens |
| `ui/dialogs` | Settings, adapter configuration, driver properties and event history |
| `ui/components` | Shared controls, DNS editor, diagnostic panes, charts and FXML loading |
| `resources/ui/screens`, `dialogs`, `components` | Declarative layouts, grouped like their Java owners |
| `resources/ui/nexus.css` | Control appearance and responsive visual roles |

Name classes after the content or behavior they provide: `DashboardScreen`, `SettingsDialog`, `NetworkPathPane`, `SpeedGauge`, `LatencyChart`. Use a new class for reused behavior or a substantial independently understandable unit; keep the main application flow together.

Each Java layout owner separates header, body, content blocks, updates and actions with short Spanish uppercase comments. Place nested types after the implementation. Keep presentation models with their owner unless several components need them.

## Layout and components

FXML describes the static hierarchy and control properties. Java supplies current data, dynamic rows, actions and bindings. Canvas drawing remains Java. `FxmlView` loads classpath resources and exposes their `fx:id` namespace without reflective application controllers or injected fields.

`Components` is the shared design API. Extend its existing controls before adding another implementation. Text, icon, icon/text and badge buttons share one construction path. Dialogs share a heading, body and action row, with a modal overlay that restores focus and supports nested or asynchronously closed dialogs.

Tables use shared column specifications for their headers and rows. Diagnostic state combines wording, an icon and a semantic color; unavailable measurements remain neutral. Preserve selection, scroll position and unchanged nodes during updates. Reflow a grid only when its column arrangement changes.

All application tooltips use `Components.tooltip` and appear after one second. Keep the tooltip instance when only its value changes. A tooltip describes the measured value or available action; it must not imply a successful test while data is pending.

## DNS editing

The adapter editor and Nexus orchestrator use the same DNS editor and six-provider catalog in `config/DnsPreset`. Presets only fill a draft. Applying Windows configuration remains an explicit protected operation.

DNS priority is preserved within each address family, with the combined limit defined by `NetConfig.MAX_DNS`. Empty/automatic selections retain their existing network semantics. Preset latency is source-bound ICMP from the relevant adapter, not DNS query latency or evidence that DNS resolution works. The dashboard's DNS/DNSSEC timings remain separate measurements.

Preset probes use bounded workers. Closing the owner or changing the source invalidates outstanding results so a late callback cannot update a different adapter or a discarded dialog.

## Lifecycle and performance

Only the JavaFX application thread mutates controls. Diagnostic services retain their generation checks and publish immutable results. Bandwidth tests and Nexus mode retain their existing scheduling gates.

Closing the application dismisses open dialogs and closes their background work before shutting down diagnostic executors. Closing a Nexus screen ends its transport and monitoring. Canvas components avoid repeating static drawing work while values animate.

## Device topology and WAN routes

Each device group has a stable `id` and `parentId`, separate from its visible CIDR. Preserve that identity in selection, enrichment and report snapshots; different adapters or paths can contain the same addresses. A common route stays horizontal and divergent WAN routes branch below their observed parent. `WAN n` is local route numbering, not a router's physical port number.

Automatic discovery compares two source-bound ICMP traces toward each of three destinations. It uses at most 12 hops and a configurable 12-second trace budget, with the existing 120-second upstream refresh interval. Network changes, bandwidth tests, Nexus mode and shutdown invalidate pending results.

Host discovery is bounded to 254 addresses per window and eight windows per connection. Use a known on-link prefix when available; otherwise describe the remote /24 as an inferred scan window with an unknown mask. A /16 prefix does not trigger a 65,534-host sweep. Carrier and public networks are not device scan targets. Shared windows on different WAN routes retain observed router addresses but do not assign discovered hosts to an unselectable exit.

A repeated fork may retain the first remote private interface in `10/8` or `172.16/12` as route evidence. Its address carries no inferred prefix and its block is not scanned while ownership is unknown. Single carrier continuations and `100.64/10` remain outside the device map. LAN refreshes and WAN refreshes age only their own branches; returning to a previous network never re-enables callbacks from its earlier context.

Show a MAC only when Windows observed that address on the matching local interface and prefix. Similar first four octets are an advisory family match; cloned addresses and proxy ARP prevent them from proving device identity. ICMP routes and STUN egress results are separate observations. Reports preserve the same hierarchy, route wording and incomplete discovery coverage.

## Native packaging and validation

FXML uses the `javafx.fxml` module at the same version as the other JavaFX modules. JavaFX 25 requires JDK 23 or newer and publishes the FXML module; Java 25 is supported. See the [JavaFX 25 requirements](https://openjfx.io/highlights/25/) and [FXML module documentation](https://openjfx.io/javadoc/25/javafx.fxml/module-summary.html).

Native Image must include the FXML resources and reflection metadata for the JavaFX constructors and properties those resources consume. Namespace lookup avoids reflection on Nexus controllers, but does not remove JavaFX's own metadata requirement. See [GraalVM 25 reachability metadata](https://www.graalvm.org/jdk25/reference-manual/native-image/metadata/). Nexus uses GraalVM Native Build Tools directly, with the JavaFX Windows DLLs embedded in its artifact.

Keep the explicit class entry for `javafx.fxml.FXMLLoader`: JavaFX also looks it up by name while initializing `FXMLLoaderHelper`. The development helper must preserve JavaFX's module path when launched from Gradle. Native FFM layouts belong inside their descriptor class so registering a descriptor cannot initialize Windows bindings recursively.

After changing a layout, compile with `gradle compileJava`, run the affected UI tests and inspect snapshots at 1320 and 560 pixels wide. Run `gradle removeSemicolonSpace` after Java changes. Verify new FXML types in the native executable as well as the JVM.

The existing `NEXUS_SHOT`, `NEXUS_SHOT_MS`, `NEXUS_W`, `NEXUS_H` and `NEXUS_VIEW` environment variables allow deterministic application snapshots. UI tests also support `NEXUS_THEME_TEST_SHOT` for artifact capture. Keep outputs under ignored `build/`.
