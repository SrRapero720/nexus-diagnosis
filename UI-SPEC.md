# Nexus UI

Nexus uses JavaFX 25, FXML and the existing dark Nexus palette. Naming and composition follow the functional approach of WaterUI's `../waterframes/UI-SPEC.md`; JavaFX owns layout, focus, input and accessibility.

## Organization

| Location | Responsibility |
| --- | --- |
| `NexusDiagnosis` | Application startup, stage, theme and shutdown |
| `NexusBootstrap` | Minimal classpath launcher and crash-report preparation before JavaFX loads |
| `ui/DiagnosisController` | Navigation, view switching, snapshot presentation and protected network actions |
| `orchestrator/Monitoring` | Which diagnostic task runs when; it calls back the controller through its `View` |
| `orchestrator/NetworkDiagnosis` | Discovery, shared network state, metadata retries, cancellation and immutable publication |
| `data` | Computer, adapters, segments, devices, addresses, prefixes, MACs, DNS, WAN evidence and their presets |
| `nativebridge` | Windows FFM and native network primitives |
| `ui/screens` | Dashboard (network and security views), the local load tool screen and the installer/uninstaller window (`SetupScreen`) |
| `ui/dialogs` | Settings, adapter configuration, driver properties and event history |
| `ui/components` | Shared primitives (`Components`), DNS editor, diagnostic panes (`NetworkPathPane`, `SecurityPane`, `HotVisorPane`), charts and FXML loading |
| `resources/ui/screens`, `dialogs`, `components` | Declarative layouts, grouped like their Java owners |
| `resources/ui/nexus.css` | Control appearance and responsive visual roles; colours come from the `-nx-*` tokens built by `Components.tokens()` |

Name classes after the content or behavior they provide: `DashboardScreen`, `SettingsDialog`, `NetworkPathPane`, `SecurityPane`, `SpeedGauge`, `LatencyChart`. Use a new class for reused behavior or a substantial independently understandable unit; keep the main application flow together.

Each Java layout owner separates header, body, content blocks, updates and actions with short Spanish uppercase comments. Place nested types after the implementation. Keep presentation models with their owner unless several components need them.

## Layout and components

FXML describes the static hierarchy and control properties. Java supplies current data, dynamic rows, actions and bindings. Canvas drawing remains Java. `FxmlView` loads classpath resources and exposes their `fx:id` namespace without reflective application controllers or injected fields.

`Components` is the shared design API; extend it before adding another implementation. One primitive per pattern:

| Primitive | Use |
| --- | --- |
| `segmented(...)` / `Segmented<T>` | Every mode switch (the project's "slider"): view selector, Traceroute mode, IP family, protocol, Wi-Fi tabs. One option is always selected; listeners fire only on user changes; one Tab stop on the active option, arrows move, Space activates |
| `card(...)`, `cardHeader(...)` | Cards built in FXML or code: glyph chip, title, subtitle and trailing node |
| `table(columns)` / `Table` | Tables with a shared `TableColumnSpec` header and rows; `iconCell` stacks a name and its address so tables fit at 560 px |
| `ResponsiveGrid` | Card reflow by available width; the settings dialog (height-balanced columns) and the adapter panel (two blocks stacked in one column) keep their own documented reflow |
| `copyCell`, `valueLine` | Copyable values with a single tooltip (value detail plus copy hint) |
| `pill`, `badge` | Status rows and badges with wording, icon and semantic colour |
| `dialog(...)`, `message(...)` | Modal panels with heading, body and action row; the overlay restores focus and supports nested or asynchronously closed dialogs |
| `tip`, `show`, `collapseEmpty` | Tooltip plus accessible text, visibility with `managed` bound, labels that hide when empty |
| `boxState`, `tint`, `surface` | State classes instead of hard-coded colours; unchanged states do not touch CSS |

`State.worst(strict, …)` is the single worst-state reducer for UI and report: the strict form lets pending/neutral evidence dominate, the lenient form ignores it. Unavailable measurements remain neutral. Preserve selection, scroll position and unchanged nodes during updates. Reflow a grid only when its column arrangement changes. Key/value rows share the `.nx-key` label width.

All application tooltips use `Components.tooltip`/`tip` and appear after one second. Keep the tooltip instance when only its value changes (the general-status buttons keep their button, glyph and tooltip). A tooltip describes the measured value or available action; it must not imply a successful test while data is pending.

## Title bar and views

The title bar holds, from left to right: the network | security segmented icon toggle (`I_NETWORK`, `I_SHIELD`), the "Estado general" banner and the actions (NeXus tools, event log, settings). The toggle never shrinks and does not move when warnings appear; the banner stays hidden while every measured state is clean and shows at most two warning buttons plus an overflow count.

`DashboardScreen` has two pages, each with its own scroll and reflow:

- **Red**: connection and adapters, the test mosaic (Ping, Traceroute, Bandwidth, DNS check), Wi-Fi and dual stack, and devices.
- **Seguridad** (`SecurityPane`): deep diagnosis (its progress label lives in its card), TLS interception, DNS security (DoH, DoT, DNSSEC and DNS channel per resolver), root store, proxy/PAC/WPAD and network services.

The DNS check card keeps resolution and latency (notice `dns`); DNS security has its own notice `dns-security`. Activating a notice switches to the view that owns its card, scrolls to it and pulses it. `NEXUS_VIEW=security` opens the security view for deterministic captures and MCP `nexus_window` can switch views.

## DNS editing

The IP dialog uses the DNS editor and the six providers in `data/Dns` (`Dns.PRESETS`). Presets only fill a draft. Applying Windows configuration remains an explicit protected operation, and Windows always receives canonical address text.

DNS priority is preserved within each address family, with the combined limit defined by `NetConfig.MAX_DNS`. Empty/automatic selections retain their existing network semantics. Preset latency is source-bound ICMP from the relevant adapter, not DNS query latency or evidence that DNS resolution works. The dashboard's DNS/DNSSEC timings remain separate measurements. Preset probes use a bounded fan-out view; closing the owner or changing the source invalidates outstanding results.

## Settings

The settings dialog edits a draft of the `NexusConfig` groups. Its timing section is generated from the configuration fields (label, unit, limits; ids `timing-<group>-<field>`). The bandwidth card offers the iPerf presets (`Endpoint.IPERF_QRO`, `Endpoint.IPERF_DALLAS`) and a custom host/port with the HTTP or iPerf protocol. Bandwidth has no automatic or periodic test: the gauge starts as "SIN MEDIR" and measures only when ↻ is pressed or MCP requests it.

An MCP agent asking for access opens the modal `mcp-consent-dialog` ("Solicitud de acceso al MCP"): the body reads `El agente "<model>" de "<harness>" quiere acceder al MCP de Nexus en el workspace "<workspace>"`, the subtitle names the MCP client reported at `initialize` (or "Cliente MCP sin identificar"), and the actions are Rechazar and the accented Aceptar. The window is restored and brought to the front; Esc or a click outside denies, and every request delivers exactly one decision to the waiting agent.

## Startup, window and installer

The main window opens at 16:9, sized to 85% of the primary monitor's work area, and its minimum size never exceeds that area on low-resolution screens. The `banner-diagnosis.png` intro covers the window for about 1.3 s while monitoring starts, then fades out over 0.7 s and is removed; smoke captures skip it. `SetupScreen` shows the cropped `banner-telecomm.png` above the install/update summary, desktop-shortcut and open-after options, progress and actions; the compact uninstall dialog uses `logo.png`. Banner backgrounds use the `-nx-bg-banner` token. Window icons keep the transparent `icon.png`.

## Lifecycle and performance

Only the JavaFX application thread mutates controls. Never keep an INDEFINITE `Timeline` or `AnimationTimer` running for periodic work: it keeps JavaFX pulsing at 60 Hz; periodic work runs on the orchestrator and reaches the UI through `Platform.runLater`. Skip rebuilding nodes when their inputs are unchanged. Bandwidth tests and NeXus tools pause monitoring centrally in the orchestrator.

Closing the application dismisses open dialogs and closes their background work before shutting down diagnostic executors. Closing a Nexus screen ends its transport and monitoring. Canvas components avoid repeating static drawing work while values animate.

## Device topology and WAN routes

`WanValidator` is the only WAN discoverer. The header's public IPs and the map's private routes come from the same validator rounds; topology only scans the resulting device scopes. Each observed private branch appears while its device inventory is still running and new branches trigger a coalesced scan. Public mappings are not substituted for missing private-route evidence; an echo route is paired with a public IP only when the round proves the router picks its WAN per destination.

Each segment has a stable `id` and `parentId`, separate from its visible anchor. Preserve that identity in selection, enrichment and report snapshots; different adapters or paths can contain the same addresses. A common route stays horizontal and divergent WAN routes branch below their observed parent. `WAN n` is local route numbering, not a router's physical port number.

Host discovery is bounded to 254 addresses per window and eight windows per connection. Use a known on-link prefix when available; otherwise describe the remote /24 as an inferred scan window with an unknown mask. A /16 prefix does not trigger a 65,534-host sweep. Carrier and public networks are not device scan targets. A repeated fork may retain the first remote private interface in `10/8` or `172.16/12` as route evidence without an inferred prefix; its block is not scanned while ownership is unknown. The same fork rule applies behind a VPN: a remote CPE outside `192.168/16` becomes a `VPN-WAN n` node anchored at its address only when its parent forks, so every exit of a multi-WAN site is listed; hops inside the VPN LAN or a declared VPN network are local fabric, not WAN branches. `100.64/10` and later hops stay outside the device map. The selected topology node keeps its title in the base text colour over the accent surface, and device action buttons sit right-aligned in the `Acciones` column.

Show local-link MACs only from Windows neighbors on the matching interface/prefix. A routed device may also announce its MAC through NBSTAT or a matching SNMP interface; never substitute its gateway's MAC. Similar first four octets are an advisory family match only. Reports preserve the same hierarchy, route wording and incomplete discovery coverage.

Device actions retain the row's connection. Ping offers the available IPv4/IPv6 addresses and displays its interface beside the selected target. IPv6-only rows keep the IPv4 cell empty; local IPv6 lists include every assignable non-global address. Three missed scans show `Sin respuesta`, with retained identity. Remote IPv6 announced through SNMP includes an evidence label and is not presented as proven reachability.

VPN traceroutes contain clearly named physical-carrier and tunnel legs with independent TTL numbering. Public WAN counts use `IP públicas` wording; the adapter badge reads "n IP públicas · m rutas privadas" and turns amber only with real multiple egress. Each public IP tooltip names its private route and its last validation time. No device row or WAN node is created from an uncorrelated public IP.

The Traceroute header has the shared segmented icon selector (id `trace-mode`) beside Reanalizar: `Ruta` (hop list) and `Hot visor`. Hot visor pings every responding hop of the last completed trace once per second (3 echoes per hop, bounded fan-out) on each leg's own interface and source. Each row shows a bar scaled to the round's largest added latency, the added latency over the previous responding hop and the hop mean; the largest row is highlighted and a silent hop explains ICMP rate limiting. While Hot visor probes, the Ping chart shows `En pausa: Hot visor activo`; leaving the mode, a trace re-run or invalidation, adapter changes, bandwidth tests, tools or closing resume ping.

Each adapter information panel has a retained test-egress button. Startup uses automatic interface selection; activating a button selects that adapter by GUID, clicking it again restores automatic selection. A selected disconnected adapter stays visible and the header offers an automatic-mode action when it disappears. Manual probes bind their source and reject unavailable or incompatible routes instead of falling back to another adapter.

## Native packaging and validation

FXML uses the `javafx.fxml` module at the same version as the other JavaFX modules. JavaFX 25 requires JDK 23 or newer. See the [JavaFX 25 requirements](https://openjfx.io/highlights/25/) and [FXML module documentation](https://openjfx.io/javadoc/25/javafx.fxml/module-summary.html).

Native Image must include the FXML resources and reflection metadata for the JavaFX constructors and properties those resources consume (`FxmlViewTest` checks every type used in FXML). CSS-selected skins such as `ui/components/ScrollSkin` (every `.scroll-pane`, without the viewport bitmap cache) need public-constructor reflection entries in `nexus-manual/reflect-config.json`. See [GraalVM 25 reachability metadata](https://www.graalvm.org/jdk25/reference-manual/native-image/metadata/). Keep the explicit class entry for `javafx.fxml.FXMLLoader`. Native FFM layouts belong inside their descriptor class so registering a descriptor cannot initialize Windows bindings recursively.

After changing a layout, compile with `gradle compileJava`, run the affected UI tests and inspect snapshots of both views at 1320 and 560 pixels wide. Run `gradle removeSemicolonSpace` after Java changes. Verify new FXML types in the native executable as well as the JVM.

The `NEXUS_SHOT`, `NEXUS_SHOT_MS`, `NEXUS_W`, `NEXUS_H` and `NEXUS_VIEW` (`security`, `config`, `events`, `load-test`) environment variables allow deterministic application snapshots. UI tests also support `NEXUS_THEME_TEST_SHOT` for artifact capture (`DashboardViewsTest` renders both views with sample data). Keep outputs under ignored `build/`. Every `NEXUS_*` variable is read through `Installation.env` and ignored by the Program Files copy; capture with a development build.

`NEXUS_SMOKE=true` renders without starting diagnostic traffic, registering the configuration file or requesting elevation; it keeps the stage hidden. Production PNG capture uses `ui/SceneCapture` and does not load AWT or ImageIO. The native launcher also supports `--self-test` to verify its environment handoff without starting JavaFX.

The device list and count include only observed devices in the selected network. Complete snapshots replace the UI's projection immediately; presence and metadata retention belong exclusively to `NetworkDiagnosis`.

The load screen shares `DeviceTable` with Home: identical columns, borders, typography, copy cells and portal/ping/Wake-on-LAN/port actions. Its compact schema retains hostname (or the IP when unnamed), local IPv4/IPv6, global IPv6, MAC, state and live ping. Both screens consume the same `NetworkDiagnosis` inventory and metadata retries; closing this screen removes its listener without closing the session.

The centered Saturar/Detener button runs continuously until stopped. The four-stop slider selects the total UDP broadcast rate, with the final stop explicitly labeled Maximum safe. These rates are caps, not the adapter's measured capacity. Only hardware Ethernet/Wi-Fi, an assigned private on-link IPv4 prefix and TTL one qualify. The sender checks the source/link every 100 ms and stops on changes or screen exit. A bounded 100-entry event list records start/stop, intensity changes and ping transitions.
