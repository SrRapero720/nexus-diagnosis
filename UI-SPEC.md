# Nexus UI

Nexus uses JavaFX 25, FXML and the existing dark Nexus palette. Naming and composition follow the functional approach of WaterUI's `../waterframes/UI-SPEC.md`; JavaFX owns layout, focus, input and accessibility.

## Organization

| Location | Responsibility |
| --- | --- |
| `NexusDiagnosis` | Application startup, stage, theme and shutdown |
| `NexusBootstrap` | Minimal classpath launcher and crash-report preparation before JavaFX loads |
| `ui/DiagnosisController` | Navigation, scheduling triggers, snapshot presentation and protected network actions |
| `backend/NetworkDiagnosis` | Discovery, shared network state, metadata retries, cancellation and immutable publication |
| `model` | Computer, adapters, networks, devices, assigned addresses, prefixes, DNS, WAN evidence and path MTU |
| `nativebridge` | Windows FFM and native network primitives |
| `ui/screens` | Dashboard, the local load tool screen and the installer/uninstaller window (`SetupScreen`) |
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

The IP dialog uses the DNS editor and six-provider catalog in `config/DnsPreset`. Presets only fill a draft. Applying Windows configuration remains an explicit protected operation.

DNS priority is preserved within each address family, with the combined limit defined by `NetConfig.MAX_DNS`. Empty/automatic selections retain their existing network semantics. Preset latency is source-bound ICMP from the relevant adapter, not DNS query latency or evidence that DNS resolution works. The dashboard's DNS/DNSSEC timings remain separate measurements.

Preset probes use bounded workers. Closing the owner or changing the source invalidates outstanding results so a late callback cannot update a different adapter or a discarded dialog.

## Startup, window and installer

The main window opens at 16:9, sized to 85% of the primary monitor's work area, and its minimum size never exceeds that area on low-resolution screens. The `banner-diagnosis.png` intro covers the window for about 1.3 s while monitoring starts, then fades out over 0.7 s and is removed; smoke captures skip it. `SetupScreen` shows the cropped `banner-telecomm.png` above the install/update summary, desktop-shortcut and open-after options, progress and actions; the compact uninstall dialog uses `logo.png` because the banner does not fit. Window icons keep the transparent `icon.png`.

## Lifecycle and performance

Only the JavaFX application thread mutates controls. Never keep an INDEFINITE `Timeline` or `AnimationTimer` running for periodic work: it keeps JavaFX pulsing at 60 Hz; use the probe scheduler and `Platform.runLater`. Skip rebuilding nodes when their inputs are unchanged. Diagnostic services retain their generation checks and publish immutable results. Bandwidth tests and NeXus tools retain their existing scheduling gates.

Closing the application dismisses open dialogs and closes their background work before shutting down diagnostic executors. Closing a Nexus screen ends its transport and monitoring. Canvas components avoid repeating static drawing work while values animate.

## Device topology and WAN routes

MultiWAN is the only WAN discoverer. The header's public exits and the map's private routes use the same STUN destination cohort and canonical session; topology only scans the resulting device scopes. Each observed private branch appears while its device inventory is still running. New branches trigger a coalesced scan without waiting for the periodic interval. Public mappings are not substituted for missing private-route evidence.

Each device group has a stable `id` and `parentId`, separate from its visible CIDR. Preserve that identity in selection, enrichment and report snapshots; different adapters or paths can contain the same addresses. A common route stays horizontal and divergent WAN routes branch below their observed parent. `WAN n` is local route numbering, not a router's physical port number.

Automatic discovery compares two source-bound ICMP traces toward each of three destinations. It uses at most 12 hops and a configurable 12-second trace budget, with the existing 120-second upstream refresh interval. Network changes, bandwidth tests, NeXus tools and shutdown invalidate pending results.

Host discovery is bounded to 254 addresses per window and eight windows per connection. Use a known on-link prefix when available; otherwise describe the remote /24 as an inferred scan window with an unknown mask. A /16 prefix does not trigger a 65,534-host sweep. Carrier and public networks are not device scan targets. Shared windows on different WAN routes retain observed router addresses but do not assign discovered hosts to an unselectable exit.

A repeated fork may retain the first remote private interface in `10/8` or `172.16/12` as route evidence. Its address carries no inferred prefix and its block is not scanned while ownership is unknown. Single carrier continuations and `100.64/10` remain outside the device map. LAN refreshes and WAN refreshes age only their own branches; returning to a previous network never re-enables callbacks from its earlier context.

Show local-link MACs only from Windows neighbors on the matching interface/prefix. A routed device may also announce its MAC through NBSTAT or a matching SNMP interface; never substitute its gateway's MAC. Similar first four octets are an advisory family match; cloned addresses and proxy ARP prevent them from proving device identity. ICMP routes and STUN egress results are separate observations. Reports preserve the same hierarchy, route wording and incomplete discovery coverage.

Device actions retain the row's connection. Ping offers the available IPv4/IPv6 addresses and displays its interface beside the selected target. IPv6-only rows keep the IPv4 cell empty. Three missed scans show `Sin respuesta`, with retained identity; an unanswered probe is not a verified disconnection. The local assignment refresh cannot age a remote VPN LAN. Remote IPv6 announced through SNMP includes an evidence label and is not presented as proven reachability.

VPN traceroutes contain clearly named physical-carrier and tunnel legs with independent TTL numbering. Missing outer endpoint/route evidence remains visible. Public WAN counts use `IP públicas` wording and explain why they can differ from the private branches in the map. No additional device row or WAN node is created from an uncorrelated public IP.

The Traceroute card has a discrete `TraceMode` slider (same `nx-load-level` look as the load-test intensity): `Ruta` (hop list) and `Hot visor`. Hot visor pings every responding hop IP of the last completed trace once per second (3 echoes per hop, concurrent but bounded), on each leg's own interface and source, so the retained test-egress adapter and VPN carrier/tunnel legs keep their scope. Each row shows a bar scaled to the round's largest added latency (accent purple to red by that ratio), the added latency over the previous responding hop in the same leg, and the hop mean; the largest row is highlighted. A hop with no reply shows a warning icon explaining that routers often rate-limit ICMP. While Hot visor probes, the Ping chart is disabled with `En pausa: Hot visor activo` and the ping loop is paused; leaving the mode, a trace re-run or invalidation, adapter changes, bandwidth tests, tools or closing resume it.

Each adapter information panel has a retained test-egress button. Startup uses automatic interface selection; activating a button selects that adapter by GUID and clears the other buttons. Clicking the selected button restores automatic selection. A selected disconnected adapter stays visible; the header also provides an automatic-mode action when the selected adapter disappears. Selection cancels measurements and restarts diagnostic generations without editing Windows network configuration. Manual probes bind their source and reject unavailable or incompatible routes instead of falling back to another adapter.

## Native packaging and validation

FXML uses the `javafx.fxml` module at the same version as the other JavaFX modules. JavaFX 25 requires JDK 23 or newer and publishes the FXML module; Java 25 is supported. See the [JavaFX 25 requirements](https://openjfx.io/highlights/25/) and [FXML module documentation](https://openjfx.io/javadoc/25/javafx.fxml/module-summary.html).

Native Image must include the FXML resources and reflection metadata for the JavaFX constructors and properties those resources consume. Namespace lookup avoids reflection on Nexus controllers, but does not remove JavaFX's own metadata requirement. CSS-selected skins such as `ui/components/ScrollSkin` (every `.scroll-pane`, without the viewport bitmap cache) need public-constructor reflection entries in `nexus-manual/reflect-config.json`. See [GraalVM 25 reachability metadata](https://www.graalvm.org/jdk25/reference-manual/native-image/metadata/). Nexus uses GraalVM Native Build Tools directly, with the JavaFX Windows DLLs embedded in its artifact.

Keep the explicit class entry for `javafx.fxml.FXMLLoader`: JavaFX also looks it up by name while initializing `FXMLLoaderHelper`. The development helper must preserve JavaFX's module path when launched from Gradle. Native FFM layouts belong inside their descriptor class so registering a descriptor cannot initialize Windows bindings recursively.

After changing a layout, compile with `gradle compileJava`, run the affected UI tests and inspect snapshots at 1320 and 560 pixels wide. Run `gradle removeSemicolonSpace` after Java changes. Verify new FXML types in the native executable as well as the JVM.

The existing `NEXUS_SHOT`, `NEXUS_SHOT_MS`, `NEXUS_W`, `NEXUS_H` and `NEXUS_VIEW` environment variables allow deterministic application snapshots. UI tests also support `NEXUS_THEME_TEST_SHOT` for artifact capture. Keep outputs under ignored `build/`. Every `NEXUS_*` variable, `NEXUS_LOG_LEVEL` included, is read through `Installation.env` and ignored by the Program Files copy, which runs elevated with the user's environment; capture with a development build.

`NEXUS_SMOKE=true` renders without starting diagnostic traffic or requesting elevation; it keeps the stage hidden. `NEXUS_VIEW=load-test` selects the local load screen. Production PNG capture uses `ui/SceneCapture` and does not load AWT or ImageIO. The native launcher also supports `--self-test` to verify its environment handoff without starting JavaFX.

The device list and count include only observed devices in the selected network. Public WAN exits remain in the adapter panel, which distinguishes confirmation and recent/historical observations. Complete snapshots replace the UI's projection immediately; presence and metadata retention belong exclusively to `NetworkDiagnosis`.

The load screen shares `DeviceTable` with Home: identical columns, borders, typography, copy cells and portal/ping/Wake-on-LAN/port actions. Its compact schema retains hostname, local IPv4/IPv6, global IPv6, MAC, state and live ping. A horizontal viewport preserves the table at narrow widths. Both screens consume the same `NetworkDiagnosis` inventory and metadata retries; closing this screen removes its listener without closing the session.

The centered Saturar/Detener button runs continuously until stopped. The four-stop slider selects 128, 256, 512 or 1024 KiB/s of total UDP broadcast traffic, with the final stop explicitly labeled Maximum safe. These rates are caps, not the adapter's measured capacity. Only hardware Ethernet/Wi-Fi, an assigned private on-link IPv4 prefix and TTL one qualify. VPNs, virtual interfaces, upstream routes and public/shared-carrier prefixes cannot be selected. The sender checks the source/link every 100 ms and stops on changes or screen exit. A bounded 100-entry event list records start/stop, intensity changes and ping transitions; counters report elapsed time and effective throughput. Monitoring rotates over large device inventories.

Private WAN nodes display their correlated public addresses in their map detail and router table row. Uncorrelated public exits remain in the adapter panel and canonical WAN state. They never create device rows or public-exit labels on local map nodes. Device rows come exclusively from observed network devices. Public and private addresses are never paired by display position. Header, table and report consume the same immutable `Wan` objects.
