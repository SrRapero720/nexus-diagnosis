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
| `ui/screens` | Dashboard (network and security views) and the installer/uninstaller window (`SetupScreen`) |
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
| `segmented(...)` / `markedSegmented(...)` / `Segmented<T>` | Every mode switch (the project's "slider"): view selector, Traceroute mode, IP family, protocol, Wi-Fi tabs, adapter selector. One option is always selected; listeners fire only on user changes; one Tab stop on the active option, arrows move, Space activates. The marked variant puts a marker node before each label (the view selector's glyph); the adapter selector adds its connection thumbs itself, only while a disconnected adapter is listed |
| `card(...)`, `cardHeader(...)` | Cards built in FXML or code: glyph chip, title, subtitle and trailing node |
| `table(columns)` / `Table` | Tables with a shared `TableColumnSpec` header and rows; `iconCell` stacks a name and its address so tables fit at 560 px |
| `ResponsiveGrid` | Card reflow by available width; the settings dialog (height-balanced columns) and the adapter panel (two equal divisions from 620 px, stacked below) keep their own documented reflow |
| `copyCell`, `valueLine` | Copyable values with a single tooltip (value detail plus copy hint) |
| `pill`, `badge` | Status rows and badges with wording, icon and semantic colour |
| `dialog(...)`, `message(...)` | Modal panels with heading, body and action row; the overlay restores focus and supports nested or asynchronously closed dialogs |
| `tip`, `show`, `collapseEmpty` | Tooltip plus accessible text, visibility with `managed` bound, labels that hide when empty |
| `boxState`, `tint`, `surface` | State classes instead of hard-coded colours; unchanged states do not touch CSS |

`State.worst(strict, …)` is the single worst-state reducer for UI and report: the strict form lets pending/neutral evidence dominate, the lenient form ignores it. Unavailable measurements remain neutral. Preserve selection, scroll position and unchanged nodes during updates. Reflow a grid only when its column arrangement changes. Key/value rows share the `.nx-key` label width.

All application tooltips use `Components.tooltip`/`tip`: they appear after one second and stay visible for as long as the pointer rests on the node (`showDuration` is indefinite; JavaFX would hide them after five seconds), hiding only when the pointer leaves it or clicks. Keep the tooltip instance when only its value changes (the general-status buttons keep their button, glyph and tooltip). A tooltip describes the measured value or available action; it must not imply a successful test while data is pending.

## Title bar and views

The title bar holds, from left to right: the network | security segmented toggle (`I_NETWORK` `Red` and `I_SHIELD` `Seguridad`, icon and text), the `banner-diagnosis-wide-alpha.png` brand centred in the window (44 px tall, loaded at twice that height for HiDPI; it shrinks before overlapping the toggle or the actions) and the actions (NeXus tools, event log, settings). The toggle never shrinks or moves.

The "Estado general" warnings live in a floating drawer (`DashboardScreen.Drawer`: `HIDDEN`, `PEEK`, `OPEN`) that hangs from the bottom edge of the title bar over the active view, centred and at most 812 px wide; its host clips it so it never paints over the header and never displaces content. It stays hidden while every measured state is clean, eases out until only its 15 px edge with the grip shows when a warning appears, opens fully (ease-out) while the pointer is over it, retracts to the edge (ease-in) when the pointer leaves or a notice is activated, and eases in behind the header once the last warning clears. The strip shows at most two warning buttons plus an overflow count.

`DashboardScreen` has two pages, each with its own scroll and reflow:

- **Red**: connection and adapters, one test mosaic (Ping, Bandwidth, Traceroute, deep diagnosis, DNS check, dual stack and Wi-Fi: from 1490 px the Traceroute spans the first two rows on the right with `Diagnóstico profundo` below it, the DNS check and `Doble pila / IPv6` split the width under Ping and Bandwidth in equal halves and Wi-Fi closes the left side; two columns below that, with the DNS check beside the dual stack from 1000 px and alone from 680 px so its seven columns never scroll horizontally; one column below), and devices. The deep diagnosis card keeps its progress label. The Ping card's `Limpiar` button (id `ping-clear`) appears only while a device address overrides the configured target and restores it. The dual stack card (`Salud de la IPv6`) lists the IPv6 pills with `Happy Eyeballs` as the last one: its state carries the verdict and its tooltip the verdict text and averages; the races table stays below. The NeXus tools button opens the `Herramientas NeXus` dialog, empty for now (`Sin herramientas disponibles por ahora`).
- **Seguridad** (`SecurityPane`): TLS interception, root store and network services. The system proxy, WPAD and PAC are shown by the `VPN / Proxy` badge of the adapter card and its dialog.

The DNS check card shows resolution and latency plus the DoH, DoT, DNSSEC and DNS channel pills per resolver, with the security verdict as the icon of its header: resolution raises the notice `dns` and security the notice `dns-security`, both pointing at the same card, which paints the worse of the two. Activating a notice switches to the view that owns its card, scrolls to it and pulses it. `NEXUS_VIEW=security` opens the security view for deterministic captures and MCP `nexus_window` can switch views.

## DNS editing

The IP dialog uses the DNS editor and the six providers in `data/Dns` (`Dns.PRESETS`). Presets only fill a draft. Applying Windows configuration remains an explicit protected operation, and Windows always receives canonical address text.

DNS priority is preserved within each address family, with the combined limit defined by `NetConfig.MAX_DNS`. Empty/automatic selections retain their existing network semantics. Preset latency is source-bound ICMP from the relevant adapter, not DNS query latency or evidence that DNS resolution works. The dashboard's DNS/DNSSEC timings remain separate measurements, shown in one `Latencia/DNSSEC` column as `7ms/9ms` (`—` for a missing side). Preset probes use a bounded fan-out view; closing the owner or changing the source invalidates outstanding results.

## Settings

The settings dialog edits a draft of the `NexusConfig` groups. Its timing section is generated from the configuration fields (label, unit, limits; ids `timing-<group>-<field>`). The bandwidth card offers the iPerf presets (`Endpoint.IPERF_QRO`, `Endpoint.IPERF_DALLAS`) and a custom host/port with the HTTP or iPerf protocol. Bandwidth has no automatic or periodic test: the gauge starts as "SIN MEDIR" and measures only when ↻ is pressed or MCP requests it.

An MCP agent asking for access opens the modal `mcp-consent-dialog` ("Solicitud de acceso al MCP"): the body reads `El agente "<model>" de "<harness>" quiere acceder al MCP de Nexus en el workspace "<workspace>"`, the subtitle names the MCP client reported at `initialize` (or "Cliente MCP sin identificar"), and the actions are Rechazar and the accented Aceptar. The window is restored and brought to the front; Esc or a click outside denies, and every request delivers exactly one decision to the waiting agent.

## Startup, window and installer

The main window opens at 16:9, sized to 85% of the primary monitor's work area, and its minimum size never exceeds that area on low-resolution screens. The `banner-diagnosis.png` intro covers the window for about 1.3 s while monitoring starts, then fades out over 0.7 s and is removed; smoke captures skip it. `SetupScreen` shows the cropped `banner-telecomm.png` above the install/update summary, desktop-shortcut and open-after options, progress and actions; the compact uninstall dialog uses `logo.png`. Banner backgrounds use the `-nx-bg-banner` token. Window icons keep the transparent `icon.png`.

## Lifecycle and performance

Only the JavaFX application thread mutates controls. Never keep an INDEFINITE `Timeline` or `AnimationTimer` running for periodic work: it keeps JavaFX pulsing at 60 Hz; periodic work runs on the orchestrator and reaches the UI through `Platform.runLater`. Skip rebuilding nodes when their inputs are unchanged. Bandwidth tests and NeXus tools pause monitoring centrally in the orchestrator.

Closing the application dismisses open dialogs and closes their background work before shutting down diagnostic executors. Closing a Nexus screen ends its transport and monitoring. Canvas components avoid repeating static drawing work while values animate.

## Device topology and WAN routes

`WanValidator` is the only WAN discoverer. The header's public IPs and the map's private routes come from the same validator rounds; topology only scans the resulting device scopes. Each observed private branch appears while its device inventory is still running and new branches trigger a coalesced scan. Public mappings are not substituted for missing private-route evidence; an echo route is paired with a public IP only when the round proves the router picks its WAN per destination. A trace whose only private hop is the connection gateway (or a silent trace whose gateway is a device of the LAN root), with no deeper route node on that interface, pairs the public IP with the LAN root itself (hop = gateway), so a plain network shows its public IP under its router and in the node detail (`192.168.1.1 → 8.8.8.8`).

Each segment has a stable `id` and `parentId`, separate from its visible anchor. Preserve that identity in selection, enrichment and report snapshots; different adapters or paths can contain the same addresses. A common route stays horizontal and divergent WAN routes branch below their observed parent. `WAN n` is local route numbering, not a router's physical port number.

Host discovery is bounded to 254 addresses per window and eight windows per connection. Use a known on-link prefix when available; otherwise describe the remote /24 as an inferred scan window with an unknown mask. A /16 prefix does not trigger a 65,534-host sweep. Carrier and public networks are not device scan targets. A repeated fork may retain the first remote private interface in `10/8` or `172.16/12` as route evidence without an inferred prefix; its block is not scanned while ownership is unknown. The same fork rule applies behind a VPN: a remote CPE outside `192.168/16` becomes a `VPN-WAN n` node anchored at its address only when its parent forks, so every exit of a multi-WAN site is listed; hops inside the VPN LAN or a declared VPN network are local fabric, not WAN branches. The VPN LAN is also inferred as the /24 of a private /32 tunnel address when one of the tunnel's own routes covers it; that window is local fabric and is swept, also while the selected test adapter is the tunnel's carrier. `100.64/10` and later hops stay outside the device map. The card shows no description or coverage text; the sketch starts at the non-selectable `Esta PC` origin node (id `topology-origin`, the host name as detail), from which every root hangs. The selected topology node keeps its title in the base text colour over the accent surface, and device action buttons sit right-aligned in the `Acciones` column.

Show local-link MACs only from Windows neighbors on the matching interface/prefix. A routed device may also announce its MAC through NBSTAT or a matching SNMP interface; never substitute its gateway's MAC. Similar first four octets are an advisory family match only. Reports preserve the same hierarchy, route wording and incomplete discovery coverage.

Device actions retain the row's connection. Ping offers the available IPv4/IPv6 addresses and displays its interface beside the selected target. IPv6-only rows show `—` in the IPv4 cell; the IPv4 and IPv6 cells list only the lines that exist, vertically centred, and the gateway row shows its validated public IP under its IPv4 (the tooltip names the private route). The table has no `Fabricante` column: the `Dispositivo` first line is the printer's announced name (or model) for printers, the name the phone itself announces (or its model) for mobiles, otherwise the vendor, the hostname or the IP, while `Host` keeps the hostname; the second line is the device type and a third optional line the model. Mobile types are `Android` (from ADB or Quick Share announcements or an Android model name), `iPhone / iPad` (from Continuity announcements without a Mac model or an iPhone/iPad name) and `Móvil` (a phone-like name without platform evidence), all three with the phone glyph; a laptop announcing Quick Share stays `Portátil`. `Punto de acceso` (access points and mesh units: Omada EAP, UniFi UAP/U6, Aironet, Orbi, Deco, eero, Ruckus, Aruba) uses the Wi-Fi glyph, and `Router` (the gateway or an ONT) uses the same route glyph as the sketch's router and ONT nodes; the generic device keeps the network glyph. The evidence line names the mDNS sources (`ADB`, `Quick Share`, `Continuity`). Devices reached through a VPN have no MAC: their vendor and name come from SNMP, NBNS or the certificate of their HTTPS portal (`TLS` source, for example a Proxmox node or a NAS). Local IPv6 lists include every assignable non-global address. Three missed scans show `Sin respuesta`, with retained identity. Remote IPv6 announced through SNMP includes an evidence label and is not presented as proven reachability.

VPN traceroutes show the physical-carrier and tunnel legs as one continuously numbered exit trajectory, without leg headers. Public WAN counts use `IP públicas` wording inside the connection detail dialog ("n IP públicas · m rutas privadas"; a plain network counts its gateway as one private route). Each public IP tooltip names its private route and its last validation time. No device row or WAN node is created from an uncorrelated public IP.

The Traceroute header has the shared segmented icon selector (id `trace-mode`) beside Reanalizar, which matches the selector's height: `Ruta` (hop list) and `Hot visor`. The hop list is live: a launched hop shows `midiendo…` with its partial tuple (`1.20 ms · * · …`) and gets its verdict when its three probes complete; consecutive silent complete hops collapse into one `sin respuesta xN` row. A hop with one reply out of three that no later hop answers in full (`posible pérdida de paquetes`) or a persistent latency rise (`salto de latencia +N ms`) is amber and turns the card and the `Traceroute` notice amber; a carrier leg that cannot be traced explains why in its own row. Hot visor repeats, on each leg's own interface and source and in rounds that start every second and last as long as their slowest hop, a controlled trace to every responding hop of the last completed trace: three TTL-limited probes toward the leg destination that must answer from the same IP (another address reads `otra IP`: the route changed) give the hop mean, and three direct echoes decide its visibility; a hop that answers no direct echo keeps the warning icon (ICMP restrictions) beside its bar. Each row shows a bar scaled to the round's largest added latency, the added latency over the previous responding hop and the hop mean; the largest row is highlighted and a hop without TTL replies in a round reads `sin eco`. While Hot visor probes, the Ping chart shows `En pausa: Hot visor activo`; leaving the mode, a trace re-run or invalidation, adapter changes, bandwidth tests or closing resume ping.

The `Conexión y adaptadores` card is one block. Its subtitle reads `Adaptadores: n de m conectados` and counts every adapter; the header holds the automatic-test action and the eye button (id `adapter-visibility`, `Mostrar adaptadores desconectados` / `Ocultar adaptadores desconectados`). Disconnected adapters are hidden by default: the full-width segmented selector (id `adapter-selector`) lists the connected ones plus the adapter selected as test egress, and every adapter when none is connected; while it would list a single adapter it stays in the tree but hidden and unmanaged, so the panel takes its place. The round thumb (accent while connected, amber while disconnected, ink on the selected button) and the ` · conectado` / ` · desconectado` tooltip suffix appear only while a disconnected adapter is listed; otherwise the buttons carry no marker. The body shows only the selected adapter's panel in two equal divisions from 620 px (one column below): the `Adaptador` division (title line with the egress, settings and report actions; the identity line, MAC, ISP name without ASN, MTU, Errores, Descartes with small status icons, `Unicast / No unicast` packet counters with the storm icon, gateways and default routes; then a growing spacer and, at the foot of the division, the state strip with the connection pill followed by the clickable `VPN / Proxy: No|Activo`, `DHCP: n` and `Conflictos IP / DAD / ARP: n` pills, which wrap to the division width and open the `Detalle del sondeo y la conexión` dialog with the probe evidence: link and WAN validation, tunnels and system proxy, DHCP responders, conflicts and LAN access/traffic reasons) and the `IP` division (public, local, GUA prefix and DNS; missing values read `—`). Full-tunnel VPN adapters (TUNNEL or OTHER category with an internet route or the effective egress; mobile broadband never) are not listed: they are embedded into their carrier (the RAS carrier, else the primary physical adapter), which adds their addresses with a `VPN` badge, degrades its MTU to the tunnel's, shows the tunnel's gateway and routes and turns `VPN / Proxy` active; private bridges without an internet route (ZeroTier, split tunnels) keep their own row.

Each adapter panel has a retained test-egress button. Startup uses automatic interface selection; activating a button selects that adapter by GUID, clicking it again restores automatic selection, and the header offers an automatic-mode action while a selection is active. Manual probes bind their source and reject unavailable or incompatible routes instead of falling back to another adapter.

## Native packaging and validation

FXML uses the `javafx.fxml` module at the same version as the other JavaFX modules. JavaFX 25 requires JDK 23 or newer. See the [JavaFX 25 requirements](https://openjfx.io/highlights/25/) and [FXML module documentation](https://openjfx.io/javadoc/25/javafx.fxml/module-summary.html).

Native Image must include the FXML resources and reflection metadata for the JavaFX constructors and properties those resources consume (`FxmlViewTest` checks every type used in FXML). CSS-selected skins such as `ui/components/ScrollSkin` (every `.scroll-pane`, without the viewport bitmap cache) need public-constructor reflection entries in `nexus-manual/reflect-config.json`. See [GraalVM 25 reachability metadata](https://www.graalvm.org/jdk25/reference-manual/native-image/metadata/). Keep the explicit class entry for `javafx.fxml.FXMLLoader`. Native FFM layouts belong inside their descriptor class so registering a descriptor cannot initialize Windows bindings recursively.

After changing a layout, compile with `gradle compileJava`, run the affected UI tests and inspect snapshots of both views at 1320 and 560 pixels wide. Run `gradle removeSemicolonSpace` after Java changes. Verify new FXML types in the native executable as well as the JVM.

The `NEXUS_SHOT`, `NEXUS_SHOT_MS`, `NEXUS_W`, `NEXUS_H` and `NEXUS_VIEW` (`security`, `config`, `events`) environment variables allow deterministic application snapshots. UI tests also support `NEXUS_THEME_TEST_SHOT` for artifact capture (`DashboardViewsTest` renders both views with sample data). Keep outputs under ignored `build/`. Every `NEXUS_*` variable is read through `Installation.env` and ignored by the Program Files copy; capture with a development build.

`NEXUS_SMOKE=true` renders without starting diagnostic traffic, registering the configuration file or requesting elevation; it keeps the stage hidden. Production PNG capture uses `ui/SceneCapture` and does not load AWT or ImageIO. The native launcher also supports `--self-test` to verify its environment handoff without starting JavaFX.

The device list and count include only observed devices in the selected network. Complete snapshots replace the UI's projection immediately; presence and metadata retention belong exclusively to `NetworkDiagnosis`.
