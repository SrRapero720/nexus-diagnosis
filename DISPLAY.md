# DISPLAY.md — Complete UI field inventory

Every field the UI renders, ordered by category and group, with its dynamic behavior and every
possible state. Spanish literals are quoted exactly as painted. Code pointers use `file:line`
against the current tree (`src/main/java/com/nexus/diagnosis/` implied for `.java`).

Sources of truth: `ui/DashboardView.java` (layout + mutable nodes), `ui/MainController.java`
(feeds), `ui/DnsPills.java` / `ui/PathPills.java` / `ui/InterferencePills.java` (state + wording
mappers), `ui/ConfigView.java`, `ui/Gauge.java`, `ui/Sparkline.java`, `ui/DiagnosisApp.java`.

---

## 0. Shared state grammar

All verdicts use the four-state pill `DnsPills.State` (`ui/DnsPills.java:20`), painted as a
**shape glyph + CSS color class** (never color alone, `ui/DashboardView.java:273-289`):

| State | Glyph | CSS class | Meaning |
|---|---|---|---|
| `GOOD` | `I_CHECK_C` (circled check) | `nx-good` | verified healthy |
| `BAD` | `I_X_C` (circled X) | `nx-bad` | confirmed problem |
| `AMBER` | `I_WARN` (warning) | `nx-warn` | degraded / weak evidence |
| `NEUTRAL` | `I_MORE` (ellipsis) | `nx-neutral` | not probed / informational — **never seeded green** |

Recurring building blocks:
- **`VLine`** (verdict line): glyph + value text + tooltip, switched with `setV` (`ui/DashboardView.java:291-308`). Initial state is always `NEUTRAL` with text `—` and tooltip `Sin medir`.
- **`StatePill`**: glyph(+text) pill with tooltip (`ui/DashboardView.java:249-271`).
- **Timestamps**: cards show `medido a las HH:mm` (`ui/PathPills.java:227`, `ui/InterferencePills.java:256`); DNS pill tooltips show `· Última comprobación: HH:mm:ss` (`ui/DnsPills.java:86`).
- **Rates**: `NetTool.rateLine` → integer `N Mbps` below 1000, `N.NN Gbps` above (`net/NetTool.java:28`).
- **Honest pending**: every section starts with an explicit unmeasured state (`—`, `Sin datos`, `Buscando…`), never a fake seeded value.

---

## 1. Window and title bar

| Field | Value / states | Pointer |
|---|---|---|
| Window title | `Nexus Diagnosis` (`NexusDiagnosis.NAME`) | `ui/DiagnosisApp.java:51` |
| Window size | 1320×860 initial (overridable via `NEXUS_W`/`NEXUS_H`), min 560×520, dark title bar | `ui/DiagnosisApp.java:48-59` |
| Brand block | `Nexus Diagnosis` + subtitle `Diagnóstico de internet y red local` | `ui/MainController.java:205` |
| Button `Reporte en PDF` | save icon (`I_SAVE`); opens a `FileChooser` save dialog (initial name `nexus-diagnosis-report-YYYYMMdd-HHmmss.pdf` from `PdfReportRenderer.suggestedName`), then builds+renders+writes the PDF off the FX thread; disabled while generating, re-enabled on success or failure; logs path+byte size on success, warns on failure; no status label | `ui/MainController.java:210-262`, `report/PdfReportRenderer.java` |
| Button `Configuración` | opens the config view (dashboard hidden, not destroyed) | `ui/MainController.java:215-233` |
| Env shortcuts | `NEXUS_VIEW=config` opens config at startup; `NEXUS_SHOT=<png>` (+`NEXUS_SHOT_MS`) snapshots the scene and exits | `ui/MainController.java:185`, `ui/DiagnosisApp.java:82` |

Views: **Dashboard** (default) and **Configuración**, stacked in the same `StackPane`; config is
rebuilt fresh on every open so cancel discards edits (`ui/MainController.java:227`).

---

## 2. Identity strip (top of dashboard)

Three columns (`ui/DashboardView.java:331-378`), kickers rendered uppercase.

### 2.1 Column `PROVEEDOR`

| Row | Field | Dynamic states | Pointer |
|---|---|---|---|
| `ISP` | ISP name | `Detectando…` → RDAP ISP name, or `Sin datos` when the single-shot probe finished empty | `:333`, `:1575` |
| `ISP` | ASN sub-line | hidden (`""`) → `· AS17072`-style label | `:1576` |
| `ISP` | egress ASN sub-line | hidden → `salida <AS label>` (first public hop's AS) | `:1071` |
| `Origen` | identity source | `—` → `vía <source>` (e.g. `vía cymru+rdap`) | `:1064` |
| `Origen` | MMDB chip | `Base ASN local: —` → `Base ASN local: cargada` (outline tag) / `Base ASN local: ausente` (neutral tag) | `:1066` |
| `Túnel / VPN` | tunnel verdict (VLine) | `Comprobando…` (NEUTRAL) → GOOD `Sin túnel en la ruta por defecto` / AMBER `Túnel/adaptador virtual: <friendly>` / NEUTRAL `no se pudo correlacionar` | `:346`, `:1049-1061` |

### 2.2 Column `IP (IPV4 / IPV6)`

All three rows are v4-over-v6 stacks; each line is a selectable/copyable text field aligned right;
`—` when missing; the v6 line only exists when a v6 address is present (`:438-451`).

| Row | Field | Dynamic behavior | Pointer |
|---|---|---|---|
| `Puerta de enlace` | gateway v4 + v6 | `—` → adapter facts | `:1567` |
| `Pública` | public v4 + v6 | `—` → identity probe result | `:1573-1580` |
| `Pública` | badge `CGNAT` | appears next to the public v4 when carrier NAT is detected; tooltip accumulates the RFC 6598 criteria that actually fired: `rango compartido 100.64/10 (a)`, `≥2 capas de NAT privadas (b)`, `AS del primer salto público == AS público (c)`; before any criterion lands: `NAT del operador (RFC 6598) · criterio por confirmar` | `:1583-1601`, `ui/PathPills.java:193` |
| `Local` | local v4 + v6 | `—` → adapter facts | `:1567` |

### 2.3 Column `SALUD DE DNS`

| Field | Dynamic behavior | Pointer |
|---|---|---|
| `DNS` row | up to 4 DNS servers of the active adapter, stacked v4-before-v6, each copyable | `:431-435` |
| Pills `DoH` `DoT` `DNSSEC` `Fugas` | worst-case aggregate across all resolvers (severity: GOOD < NEUTRAL < AMBER < BAD, `ui/DnsPills.java:63-81`); tooltip `<name> (peor caso) · Última comprobación: HH:mm:ss`; initial tooltip `<name> · sin sondear`; reset to NEUTRAL after editing resolvers | `:461-478`, `:632-647`, `:669-675` |

---

## 3. Test mosaic

Four cards (`ui/DashboardView.java:482-530`).

### 3.1 Card `Ping` (`:532-553`)

| Field | States / behavior | Pointer |
|---|---|---|
| Subtitle | `→ <pingHost>` (default `→ 8.8.8.8`); follows the configured host | `:551`, `:1676` |
| Big number | `—` → last RTT in ms (int) | `:534`, `:1603` |
| Unit | fixed `ms latencia` | `:536` |
| Loss | `— pérdida` → `N% pérdida`; `:warn` pseudo-class flips on when N ≠ 0 | `:535`, `:1609-1610` |
| Sparkline | empty until ≥2 successful samples; accent line + gradient fill, dashed guides: max (amber) above, min (green) below; y-axis autoscales | `ui/Sparkline.java:37-85`, `ui/MainController.java:569` |
| Footer `mín` / `prom` / `máx` / `jitter` | `—` each → ints; jitter = (max−min)/2; window = `pingCount` samples; unresolvable host counts as loss | `:542-548`, `ui/MainController.java:546-583` |

Cadence: every `pingIntervalMs` (min 200 ms), skipped while bandwidth runs or a probe is in flight.

### 3.2 Card `Ancho de banda` (`:585-620`, gauge `ui/Gauge.java`)

| Field | States / behavior | Pointer |
|---|---|---|
| Subtitle | `Listo` → `Preparando…` → `Midiendo descarga…` / `Midiendo subida…` → `Completado` / `Error` | `ui/MainController.java:675-729` |
| Button `Reanalizar` | disabled during the test | `:140`, `ui/MainController.java:674` |
| Gauge | 245° arc, dual scale: 0–1G in 100M steps (labels `0`, `0.5G`, `1G`) on the first half, 1–10G in 1G steps (`2G`…`10G`) on the second; needle animated ~60fps with easing; download = blue gradient, upload = purple gradient (`:upload` pseudo-class on the number); needle returns to 0 on completion | `ui/Gauge.java:20-148` |
| Center label | `LISTO` → `DESCARGA` / `SUBIDA` → `COMPLETADO` / `ERROR` | `:612`, `ui/MainController.java:675-729` |
| Center number + unit | animated value from the needle; `N Mbps` below 1000, `N.NN Gbps` above | `:1713-1724` |
| Center ping line | live latency under load: `ping N ms` (last sample of the bufferbloat ICMP sampler, ~200 ms cadence) during the measuring phases; empty when idle or when ICMP is unavailable | `:613`, `ui/MainController.java:691-698`, `net/Bufferbloat.java` |
| Legend `Descarga` / `Subida` / `Jitter` | `—` each → `rateLine(dl)`, `rateLine(ul)`, `N ms` on finish | `:595-602`, `:1726-1730` |

Bandwidth is exclusive: probes, trace, discovery and DNS sweeps skip while it runs; the very first
completion triggers everything else (`ui/MainController.java:740-749`).

### 3.3 Card `Traceroute` (`:555-583`)

| Field | States / behavior | Pointer |
|---|---|---|
| Subtitle | `Ejecutando al iniciar…` → `→ <host> · listo` (after config save) → `→ <host> · analizando…` → `→ <host> · N saltos` | `:556`, `:1680`, `ui/MainController.java:590-606` |
| Button `Reanalizar` | disabled while tracing | `ui/MainController.java:596` |
| Hop list | placeholder `Ejecutando traceroute…` → incremental rows (own scroll, min 120 / pref 200 px) | `:558-566`, `:1684-1702` |
| Hop row | hop number (accent, bold) · status dot (green = replied, gray = timeout) · IP copyable (or `· · ·`) · sub-line: reverse-DNS hostname when `traceResolve` is on and the PTR resolves (empty otherwise), `sin respuesta` on timeout · RTT `ms` colored like the dot | `:571-583`, `ui/MainController.java:818-829` |
| v4-in-v6 display | when the family is IPv6 but the target is a v4 literal, replied v4 hops are painted `::ffff:a.b.c.d` | `ui/MainController.java:593-595`, `:823` |

`Traceroute.Hop` carries the PTR name (`host`, empty when off/unresolved); with `traceResolve` on,
each probe task resolves its own PTR in parallel, so the ordered reveal is not serialized
(`net/Traceroute.java:29-64`). The hostname also lands in the report (`TraceHop.host`).

### 3.4 Card `DNS Checker` (`:622-675`)

Subtitle: `Resolución y validación de seguridad por servidor`. Table columns (`DNS_COLS`, `:113`):
`Servidor` · `IP` · `Latencia` · `Latencia (DNSSEC)` · `DoH` · `DoT` · `DNSSEC` · `Fugas` · `Estado`.
One row per configured resolver; rows are keyed **by resolver IP** so a late sweep never writes
into the wrong row after editing the list (`:1614-1629`).

| Column | States | Pointer |
|---|---|---|
| `Servidor` | globe icon + configured name | `:642` |
| `IP` | copyable | `:656` |
| `Latencia` | `…` → `N ms` / `— ms`, colored by row status | `:646`, `ui/MainController.java:476` |
| `Latencia (DNSSEC)` | `…` → `N ms` / `— ms` | `:647`, `ui/MainController.java:477` |
| Pill `DoH` / `DoT` | NEUTRAL `sin sondear` → GOOD `compatible` (SUPPORTED) / BAD `rechazado` (REFUSED) / BAD `no compatible` (UNSUPPORTED) / AMBER `sin respuesta` (TIMEOUT); tooltip `DoH: <texto> · Última comprobación: HH:mm:ss` | `ui/DnsPills.java:26-38`, `:1649-1657` |
| Pill `DNSSEC` | GOOD `valida y exige` / AMBER `valida, no exige` or `exige, no valida` / BAD `sin protección DNSSEC` / NEUTRAL `sin sondear` | `ui/DnsPills.java:41-46`, `:1659-1666` |
| Pill `Fugas` | GOOD `sin fugas` / BAD on hijack or divergence / AMBER on hosts shadowing; tooltip lists the findings: `Redirección NXDOMAIN del ISP`, `Respuesta divergente (posible manipulación §4.4)`, `Sombreado por hosts` | `ui/DnsPills.java:49-53`, `:1668-1674` |
| `Estado` tag | `…` (neutral) → `OK` (green) / `DEGRADADO` (amber, some record types failed) / `ERROR` (red, all failed) | `:235-243`, `ui/MainController.java:472-475` |

Cadence: resolver latency every 60 s; the guard sweep (hijack/divergence/hosts) same cadence, with
the expensive probes (DNSSEC/DoT/DoH) only every 5th cycle, carrying the last known values in
between (`ui/MainController.java:455-515`).

---

## 4. Section `Ruta y enlace` (`:677-717`)

Six cards in a 2-column responsive grid. All verdicts are `VLine`s (see §0); all cards carry a
`medido a las HH:mm` stamp once measured.

### 4.1 Card `Bufferbloat` — subtitle `Latencia bajo carga · nota Waveform A+…F` (`:721-728`, update `:805-827`)

| Field | States | 
|---|---|
| Verdict | NEUTRAL `— sin medir` / NEUTRAL `N/A · no disponible` (no ICMP / offline) / measured: `<grade> · <word>` where grade `A+`→GOOD `excelente`, `A`→GOOD `muy bueno`, `B`→GOOD `bueno`, `C`→AMBER `regular`, `D`→BAD `pobre`, `F`→BAD `malo` (`ui/PathPills.java:35-43`, `:1075-1085`); tooltip `baseline N ms · hinchazón ↓N ↑N ms` |
| Sub-line | `latencia bajo carga — sin medir` / `no disponible (sin ICMP / offline)` / `ping en reposo N ms → p95 ↓N [/ ↑N] ms bajo carga` |
| Load line | `carga medida: ↓ <rate> · ↑ <rate> — la subida la limita el servidor de prueba, no juzga tu enlace` |
| Fixed note | `Se remide solo con la prueba de ancho de banda` |

### 4.2 Card `Doble pila / IPv6` — subtitle `Veredicto y conexión por familia` (`:731-740`, update `:830-868`)

| Field | States |
|---|---|
| Metric `Doble pila` | GOOD `Doble pila correcta` / BAD `IPv6 rota (algunas páginas cuelgan)` / NEUTRAL `Solo IPv4` / AMBER `Solo IPv6` / AMBER `IPv4 rota` / NEUTRAL `sin medir` (`ui/PathPills.java:76-95`); tooltip with raw signals `globalV6=… · v6Gw=… · v6Dns=… · v6Egress=…` |
| Signals line | `señales v6: —` → `señales v6 · global sí/no · gw sí/no · dns sí/no · egreso sí/no` |
| Metric `IPv6 fino` (Happy Eyeballs) | GOOD `IPv6 sana` / AMBER `IPv6 lenta` / BAD `IPv6 roto — algunas páginas cuelgan` / BAD `IPv6: TLS se atasca (agujero negro de MTU)` / BAD `IPv4 sin salida` / NEUTRAL `Sin IPv6 global` (`ui/PathPills.java:98-118`); tooltip `v4 N ms · v6 N ms (v4Ok N · v6Ok N/N)` |
| Race table | columns `Ancla` · `IPv4` · `IPv6` (`EYE_COLS`, `:125`); per-leg cell: NEUTRAL `—` (not resolved) / BAD `sin conexión` / GOOD `N ms · TLS ok` / BAD `N ms · TLS atasco` / AMBER `N ms · TLS falla` (`ui/PathPills.java:121-135`); empty states `Sin datos de Happy Eyeballs`, `Sin carreras registradas` |

### 4.3 Card `Path MTU` — subtitle `Descubrimiento con Don't-Fragment` (`:743-749`, update `:871-889`)

| Field | States |
|---|---|
| Verdict | NEUTRAL `sin medir` / measured `MTU <n> · <text>` with `CLEAN`→GOOD `Ruta limpia a 1500`, `REDUCED`→AMBER `MTU reducida por el operador`, `BLACK_HOLE`→BAD `Agujero negro de MTU` / `UNKNOWN`→NEUTRAL `no disponible (offline / sin ICMP)` (`ui/PathPills.java:47-65`) |
| Sub-line | `MTU y veredicto — sin medir` / `hacia <target> · MTU del adaptador v4 N / v6 N` / `no se pudo medir (offline / sin ICMP)` |
| PPPoE hint (amber, only if the signature matches) | `Firma de enlace PPPoE: MTU v6 <n> bajo v4 <n> y PMTU <n> reducida` (`ui/PathPills.java:68-72`) |

### 4.4 Card `Adaptador y rutas` — subtitle `Inventario y rutas por defecto (§X1)` (`:782-791`, update `:1006-1046`)

| Field | States |
|---|---|
| Conflict banner | hidden / `Conflicto: varias rutas por defecto IPv4 con distinto salto (multi-gateway)` |
| Adapter rows (up, non-loopback) | category icon (WiFi/Ethernet/stream) + friendly name + `<categoría> · MTU v4/v6 [· rate]`; category text: `Ethernet`, `WiFi`, `Túnel`, `Loopback`, `Virtual/otro`; sub-line turns amber when MTU v4 ≠ v6 |
| Default route rows | `0.0.0.0/0 → <nextHop|on-link> · métrica N · if N` (or `::/0` for v6) |
| Empty states | `Sin inventario de adaptadores` / `Sin adaptadores activos` |

### 4.5 Card `NIC — hardware y driver` — subtitle `Adaptador activo (§9)` (`:752-768`, update `:893-954`)

| Field | States |
|---|---|
| NIC name | `—` / `Sin datos del NIC activo` / friendly name |
| Bus/manufacturer | `bus — · —` / `bus <PCI|USB|…> · <fabricante>` |
| Link | `enlace —` / `enlace <rate>` |
| Metric `Medio` | GOOD `conectado` (mediaConnectState 1) / BAD `desconectado` (2) / NEUTRAL `desconocido` (other) / NEUTRAL `sin datos` |
| Metric `Driver` | `<proveedor> <versión> · <fecha> · vigente` (GOOD, ≤3 years) or `· desactualizado` (AMBER, >3 years, `PathPills.MAX_DRIVER_AGE`) / NEUTRAL `sin metadatos de driver` / `sin datos` |
| Metric `Contadores` | `errores in/out · descartes in/out [ (en curso)]`; BAD when any per-second rate > 0, AMBER when only accumulated > 0, GOOD all zero (`ui/PathPills.java:162-167`) |
| Problem banner | hidden / `Problema del dispositivo: <CM_PROB text> (código N)` |
| Inventory `Drivers de red instalados` | one row per physical NIC (PCI/USB only): name + `versión · fecha` + badge `DESACTUALIZADO` when >3 years; empty `Sin drivers físicos enumerados` / `Sin metadatos de hardware` |

### 4.6 Card `WiFi — radio y congestión` — subtitle `Enlace y APs visibles (§12)` (`:771-779`, update `:957-1003`)

| Field | States |
|---|---|
| Verdict | NEUTRAL `sin datos` (no capture) / NEUTRAL `sin radio WiFi` (no WLAN interface) / NEUTRAL `radio encendido, sin asociar` (present, not connected; tooltip counts visible APs) / GOOD `<SSID> · <phy> · <signal>%` (tooltip `BSSID … · auth/cipher · canal N banda`) |
| Sub-line | `radio — sin datos` / `sin adaptador WiFi en el equipo` / `no asociado · N APs visibles` / `rx N / tx N kbps · <auth> <cipher>` |
| Histogram `Ocupación por canal (2.4/5 GHz)` | one bar per channel: `ch N` + bar (highlighted when it is the current channel) + AP count; empty `Sin APs visibles` / `Sin escaneo` |
| Congestion line | `2.4 GHz sin solape (1/6/11)` (GOOD) / `N AP(s) en 2.4 GHz fuera de 1/6/11 (solape)` — AMBER 1-2, BAD ≥3 (`ui/PathPills.java:186-189`) |

Refresh: single shot at startup; re-scanned every 60 s **only** when the active NIC is wireless
(`ui/MainController.java:352-375`).

---

## 5. Section `Interferencia` (`:1119-1230`)

Headline pill next to the section title, then 5 cards (deep diagnosis spans both columns).

**Headline** (`:1235-1239`): initial `Sin datos de interferencia`; then worst-of(TLS verdict, DNS
manipulation): `<TLS text> · Manipulación DNS detectada — ver Salud de DNS` or `· DNS sin
manipulación detectada` (`ui/InterferencePills.java:232-242`). Updated on the DNS cadence, not
frozen at the one-shot.

### 5.1 Card `Interceptación TLS` — subtitle `Verificación de cadena contra cacerts y Windows` (`:1175-1181`, update `:1251-1279`)

| Field | States |
|---|---|
| Verdict | GOOD `Sin interceptación TLS` (CLEAN) / AMBER `Inconclusivo — desfase de generación cacerts` (ANCHOR_GAP) / NEUTRAL `Nota: ancla confiada por cacerts, rechazada por Windows` (DISTRUSTED_BY_WINDOWS) / BAD `Interceptación TLS detectada` (INTERCEPTED) / BAD `Interceptor no confiable — cadena rechazada por ambas tiendas` (UNTRUSTED_INTERCEPTOR) / NEUTRAL `Sin alcance — no se pudo medir` (UNREACHABLE) / NEUTRAL `sin datos` (`ui/InterferencePills.java:30-51`); tooltip appends `— hosts: …` when hosts are flagged |
| Chain table | columns `Ancla` · `Estado` · `Emisor hoja` · `Protocolo` (`TLS_COLS`, `:205`); per-row state text = same mapping per chain, tooltip = raw detail; issuer prefers the leaf issuer org; empty `Sin datos de inspección TLS` / `Sin cadenas registradas` |

### 5.2 Card `Almacén de raíces` — subtitle `Auditoría ROOT de LocalMachine y CurrentUser` (`:1184-1192`, update `:1281-1315`)

| Field | States |
|---|---|
| Verdict | BAD `N raíz(ces) instalada(s) por el usuario` / BAD `N raíz(ces) sospechosa(s)` / GOOD `Almacén limpio` / NEUTRAL `Sin auditoría` (`ui/InterferencePills.java:99-110`); tooltip with raw counts `LM=… CU=… · fuera=… · sospechosas=… · usuario=… · caducadas=…` |
| Line 1 | `Fuera del baseline (JDK cacerts): N — informacional, raíces legacy de Windows` — always NEUTRAL |
| Line 2 | `Caducadas (aún en la tienda): N` — NEUTRAL, turns BAD only if an expired root is also suspicious |
| Line 3 | `Instaladas por usuario (CU exclusivas): N` — BAD if N>0, GOOD if 0 |
| Line 4 | `Sospechosas: N` — BAD if N>0, GOOD if 0 |

### 5.3 Card `Proxy / PAC / WPAD` — subtitle `WinINET, WinHTTP y autodetección WPAD` (`:1195-1205`, update `:1317-1346`)

| Field | States |
|---|---|
| Verdict | AMBER `WPAD activo — algo contesta wpad en esta red` (wpad resolves) / NEUTRAL `Proxy activo: <src>: <server>, …` (proxy on, informational) / NEUTRAL `WPAD activo — valor por defecto de Windows; sin respuesta WPAD en esta red` (auto-detect only) / GOOD `Sin proxy configurado` (`ui/InterferencePills.java:117-140`) |
| Config rows | `<WinINET|WinHTTP>: activo → <server>` or `: directo (sin proxy)`, plus ` · PAC <url>` when set; empty `Sin configuraciones de proxy` / `Sin datos de proxy` |
| Metric `WPAD` | NEUTRAL `WPAD desactivado` / AMBER `WPAD activo — algo contesta wpad en esta red (¿quién?)` / NEUTRAL `WPAD activo — valor por defecto de Windows; sin respuesta WPAD en esta red` (`:143-156`) |
| PAC line | hidden / `PAC: <url> (contenido no ejecutado)` — the PAC is fetched, never executed |

### 5.4 Card `Servicios de red` — subtitle `Estado de los servicios de red de Windows` (`:1207-1214`, update `:1348-1380`)

| Field | States |
|---|---|
| Verdict | GOOD `Todos los servicios vigilados están en ejecución` / BAD when BFE is down / AMBER otherwise, text `Detenido(s): <names>` / NEUTRAL `sin datos` (`ui/InterferencePills.java:161-176`) |
| Service chips | one per watched service, **BFE always first**: `<NAME> (<display>) — <StateText> (<StartTypeText>)`; per-service: running=GOOD, stopped+automatic=BAD, stopped+manual=NEUTRAL, transitional=AMBER; BFE tooltip appends `— la plataforma de filtrado WFP está caída: la red se rompe de formas confusas` |

Watched set (`net/NetServices.java:39`): `BFE`, `Dnscache`, `Dhcp`, `NlaSvc`, `netprofm`,
`iphlpsvc`, `WinHttpAutoProxySvc`, `WlanSvc`, `nsi`, `Winmgmt`. State texts (English, straight
from the SCM): `Stopped`, `Start pending`, `Stop pending`, `Running`, `Continue pending`,
`Pause pending`, `Paused`, `Unknown`; start types `Boot`, `System`, `Automatic`, `Manual`,
`Disabled`, `Unknown` (`net/NetServices.java:92-114`).

### 5.5 Card `Diagnóstico profundo` — subtitle `Sonda elevada del motor WFP (§13)` (`:1216-1230`, update `:1387-1390`)

| Field | States |
|---|---|
| Button `Diagnóstico profundo` | amber shield icon; disabled while running; created in `MainController`, injected via `setDeepControls` | `ui/MainController.java:210-213`, `:1226-1230` |
| Result label | `""` → `Ejecutando…` → verdict below | `ui/MainController.java:416-433` |
| Verdict | NEUTRAL `Sin ejecutar` / GOOD `Motor WFP abierto · código N` (OK) / AMBER `Motor WFP no abierto · código N (requiere elevación)` (REQUIRES_ELEVATION) / NEUTRAL `No ejecutado (consentimiento cancelado)` (DECLINED) / NEUTRAL `No disponible en modo desarrollo` (UNAVAILABLE_IN_DEV) / BAD `Falló el diagnóstico profundo` (FAILED) (`ui/InterferencePills.java:206-226`) |
| Metric `ETW` | GOOD `Seguimiento profundo disponible` / NEUTRAL `Seguimiento profundo requiere elevación` (expected for a standard user — never a warning) / NEUTRAL `Sin datos de capacidad ETW` (`:193-202`) |

---

## 6. Card `Dispositivos en la red local` (`:1392-1562`)

| Field | States / behavior | Pointer |
|---|---|---|
| Count tag | `0 conectados` → `N conectados` — counts only rows not marked `Desconectado` in the **selected** subnet | `:1395`, `:1531-1541` |
| Subnet tabs | horizontal strip with chain-link connectors (left→right hierarchy); each tab: kind icon + label + CIDR (mono) + device-count tag; clickable; `:active` pseudo-class on the selected one | `:1499-1529`, `:1555-1562` |
| Placeholder tab | `Explorando la red local` / `Buscando…` until the first real subnet lands | `:222`, `:1412` |
| Tab labels (from discovery) | `DHCP primario · puerta de enlace` / `DHCP secundario · doble NAT` / `Router ascendente N` / `ONT` / `Salida ONT`; suffix ` · CGNAT` when carrier NAT applies | `net/Topology.java:56`, `:147-155`, `:249`; `ui/MainController.java:772` |
| Tab icons by `Topology.Kind` | PRIMARY_DHCP → network, SECONDARY_ROUTER / UPSTREAM_ROUTER → route, ONT → stream, ONT_EGRESS → globe | `ui/MainController.java:809-816` |

Table columns (`DEVICE_COLS`, `:104`): icon · `Dispositivo` · `Fabricante` · `IPv4` ·
`IPv6 (pública / local)` · `MAC` · `Estado`.

| Column | States / behavior |
|---|---|
| Icon | glyph by `DeviceKind` (`Fluent.glyphFor`); color: accent for routers, normal gray otherwise, dark gray when offline |
| `Dispositivo` | name (initially the IP; replaced by reverse-DNS hostname when it resolves) + kind sub-label: `Router`, `Portátil`, `Sobremesa`, `Móvil`, `Reloj`, `Smart TV`, `Impresora`, `Consola`, `Altavoz`, `IoT`, `NAS`, `Cámara`, `Dispositivo` (`net/DeviceKind.java:51-67`) |
| `Fabricante` | `—` → OUI vendor when the MAC resolves |
| `IPv4` | copyable |
| `IPv6 (pública / local)` | two stacked copyable lines: routable v6 (GUA/ULA) on top, link-local `fe80::` below, correlated from the NDP neighbor table by MAC (`net/Topology.java` `v6ByMac`); `—` when the device has no NDP entry or no MAC; a rescan adopts newly-seen MAC/IPv6 without overwriting enrichment (`ui/DashboardView.java` `adoptFacts`) |
| `MAC` | copyable, `—` when ARP gave none |
| `Estado` | dot + text: `En línea` (green) / `Desconectado` (gray); rescan diff marks absentees offline instead of deleting them; enrichment never resurrects an offline row (`:1443-1492`) |

Cadence: subnet sweep every 60 s (skipped during bandwidth); OUI + reverse-DNS enrichment lands
per-row afterwards (`ui/MainController.java:436-453`, `:768-800`).

---

## 7. View `Configuración` (`ui/ConfigView.java`)

Header: back button (arrow), title `Configuración`, subtitle `Parámetros de las pruebas
automáticas`, `Cancelar`, `Guardar cambios` (accent). Cancel/back discard edits (the view is
rebuilt each open); save persists to `connection.properties` and applies hot: resolver table
rebuilt, DNS + ping schedulers restarted (`ui/MainController.java:245-253`).

### Card `Ping`
| Field | Default | Notes |
|---|---|---|
| `Host / IP destino` | `8.8.8.8` | |
| `IP` (family) | `IPv4` | segmented `IPv4`/`IPv6`; a v6 literal in the host disables IPv4 and forces IPv6 (`:216-237`); never deselectable |
| `Nº de paquetes` | `20` | sliding window size |
| `Intervalo (ms)` | `500` | floor 200 applied at use |
| `Timeout (ms)` | `2000` | |

### Card `Traceroute`
| Field | Default | Notes |
|---|---|---|
| `Host / IP destino` | `1.1.1.1` | + family selector (same rules) |
| `Máx. saltos` | `30` | |
| Checkbox `Resolver nombres de host (DNS inverso)` | off | resolves each replied hop's PTR in parallel; the hostname shows under the hop IP |

### Card `Test de ancho de banda`
| Field | Default | Notes |
|---|---|---|
| `Servidor de prueba` | `Querétaro — DataPacket iPerf` | options: `Querétaro — DataPacket iPerf` (121.127.43.65), `Dallas, TX — DataPacket iPerf` (89.187.164.1), `Personalizado`; unknown persisted values fall back to Querétaro |
| `IP` (family) | `IPv4` | both families always selectable |
| `Host personalizado (IP / URL)` | empty, prompt `IP o URL del servidor` | row visible only when `Personalizado` |
| `Protocolo` | `iPerf` | segmented `HTTP` / `iPerf` |
| `Duración (s)` | `15` | |

### Card `DNS Checkers`
| Field | Default | Notes |
|---|---|---|
| `Hostname a comprobar` | `example.com` | prompt `dominio a resolver, p. ej. example.com` |
| Resolver rows | Cloudflare 1.1.1.1 · Google 8.8.8.8 · Quad9 9.9.9.9 · ISP Nexus 80.58.61.250 | name + IP (mono) + delete button; `Añadir servidor DNS` appends an empty row; blank-IP rows are dropped on save; blank names fall back to the IP |
| `Registros a comprobar` | `A`, `AAAA`, `NS` selected | clickable tags from `A`, `AAAA`, `MX`, `TXT`, `NS`; outline = selected |

Numeric fields keep the previous value on parse failure; empty text fields keep the previous
value (`:374-390`).

---

## 8. Responsive breakpoints and known display gaps

Breakpoints (viewport width, each cached by bucket so reflow is O(1) when no boundary is crossed):

| Area | Buckets |
|---|---|
| Identity strip | 3 cols ≥760 · 2 ≥460 · 1 below (`:389-411`) |
| Mosaic | 6-col grid ≥1024 (ping/bw 2 each, trace 2×2 rows, DNS 4-wide) · 2 cols ≥680 · stacked (`:498-530`) |
| `Ruta y enlace` / `Interferencia` / Config | 2 cols ≥760 · stacked (`:701-717`, `:1147-1171`, `ui/ConfigView.java:106-120`) |

Known display notes:
- `Latencia (DNSSEC)` is measured on **every** sweep (`DnsCheck.check` always runs the DO-bit timed query, `net/DnsCheck.java:143-147`); it is the DnsGuard security pills (DNSSEC/DoT/DoH) that probe every 5th cycle, carrying the last known values in between (`ui/MainController.java:483-496`).
- With `traceResolve` off, the hop sub-line stays empty for replied hops by design (no PTR requested).
- A device with no NDP entry (v4-only, or a silent host) honestly shows `—` in the IPv6 column.
