# Stage X+1b — Path & link diagnosis UI

UI stage. Gives the path-and-link engines (X1/X3/X4/X5) a surface: a new **"Ruta y enlace"** section under the
mosaic with six cards (bufferbloat, dual-stack/IPv6, PMTU, NIC, WiFi, adapter/routes), the CGNAT/ASN detail folded
into the identity strip, an honest **Túnel / VPN** row, plus two pre-existing threading fixes. Every one-shot
handoff now reaches the screen (PMTU was log-only before). Suite: **131 tests (116 + 15 new), 2 env skips, 0 fail.**

## (a) What was built (file pointers)

- **GUI-free mapper `ui/PathPills.java`** (no javafx imports, like `DnsPills`; reuses `DnsPills.State`). Pure
  verdict→state/text/threshold logic for every card: `gradeState`, `pmtuState`/`pmtuText`/`pppoeHint`,
  `dualStackState`/`dualStackText`, `eyeState`/`eyeText`/`legState`/`legText`, `driverYear`/`driverOutdated`/
  `driverState`, `counterState`, `mediaState`, `physicalBus`, `congestionState`, `cgnatCriterionText`,
  `defaultPathNic`/`tunnelInDefaultPath` (T4 route→adapter correlation), `measuredAt`. Unit-tested in
  `test/ui/PathPillsTest.java` (15 tests, covering not-measured/measured/failed paths and every threshold boundary:
  grade cutoffs, driver-age 2019-vs-2023, counter rate-vs-total, congestion counts, date-format parsing,
  lowest-metric default-route pick).
- **`ui/DashboardView.java`** — the section and all live-update entry points:
  - `pathSection()`/`reflowPath()` — titled section, cached-bucket 2/1-col reflow (mirrors `reflowMosaic`).
  - Cards: `bloatCard`/`dualCard`/`pmtuCard`/`nicCard`/`wifiCard`/`routeCard`; updated by
    `updateBufferbloat`, `updateDualStack`, `updatePmtu`, `updateNic`, `updateWifi`, `updateRoutes`, `updateTunnel`.
  - `VLine` verdict-line abstraction (glyph + state-tinted value + tooltip) built on the existing `StatePill`;
    reused by all cards — severity is never colour-only.
  - Identity fold: `updateAsnDetail` (source note + MMDB chip), `updateEgressAsn`, and CGNAT badge with a
    per-criterion tooltip (`setCgnat(Topology.CgnatCriterion)` accumulates `cgnatReasons`, `cgnatBadge`).
  - T3 fixes: `updateResolver(String ip, …)` (IP-keyed) and `updateDeviceRow(cidr, ip, glyph…, vendor)` (merge).
- **`ui/MainController.java`** — wiring only (no probe-schedule change): `lastPmtu`/`lastAdapters` handoffs +
  `lastBloatAt`/`lastEyeAt`/`lastPmtuAt`/`lastHardwareAt`/`lastAdaptersAt` stamps; coalesced `Platform.runLater`
  pushes of every one-shot after the bandwidth test; CGNAT criterion routing; enrichment merge; IP-keyed resolver.
- **`ui/Fluent.java`** — added `I_WIFI` (U+E701) glyph.
- **`resources/ui/nexus.css`** — 7 new `nx-` classes (section-title, verdict-val, micro, cell, banner, wifi-bar,
  wifi-bar-hot); **still zero literal hex.**
- **Backend (only the brief's allowed touches):**
  - `net/AdapterFacts.java` — `Nic` gains `int ifIndex` (joins a route to its adapter; needed for the T4
    correlation). Single production call site (`capture`) + `test/net/DualStackTest.java` synthetic `Nic` updated.
  - `net/Topology.java` — `enum CgnatCriterion {SHARED_RANGE, PRIVATE_LAYERS, SAME_ASN}`; `Upstream` gains
    `Set<CgnatCriterion> reasons` (split from the old merged `cgnat` boolean). `cgnatByAsn` unchanged (still
    tested); its `true` maps to `SAME_ASN` in the controller.

## (b) Three-state model per surface

Every card handles **not-measured / measured / failed-or-unavailable** honestly (neutral is distinct from a pass;
a failure says so, never falls back to a plausible value). All measured cards show `measuredAt` ("medido a las
hh:mm") from the T1 stamps.

| Surface | not measured | measured | failed / unavailable |
| --- | --- | --- | --- |
| Bufferbloat | `lastBloat==null` → neutral "sin medir" | grade A+…F coloured; baseline→p95 + **measured load** line | `grade=="N/A"` (no ICMP/offline) → neutral "no disponible" |
| Dual-stack / Eyeballs | `null` → neutral | coarse verdict + fine Eyeballs verdict + per-anchor v4/v6 table | Eyeballs report null → "sin reporte", table shows "sin carreras" |
| PMTU | `null` → neutral | MTU + CLEAN/REDUCED/BLACK_HOLE + PPPoE narrative | `UNKNOWN` verdict → neutral "no disponible (offline/sin ICMP)" |
| NIC | `null` → neutral fields | bus/mfg, media, driver(+outdated flag), counters, problem banner, driver inventory | no device metadata → "sin metadatos" per-field |
| WiFi | `null` → neutral | connected link OR **radio present-but-not-associated** (neutral, not error) + channel histogram | `!present` → "sin radio WiFi" |
| Adapter/routes | pre-push hint | adapters + default routes + multi-gateway conflict banner | `null` snapshot → "sin inventario" |
| Túnel / VPN | "Comprobando…" until correlation | "Sin túnel…" (physical) / "Túnel/adaptador virtual: <friendly>" | correlation impossible → neutral "no se pudo correlacionar" |

## (c) Visual QA checklist

Launch the app (bandwidth test auto-runs at startup; the section fills a few seconds after it completes). Confirm:
1. **Section "Ruta y enlace"** appears under the mosaic, above the device table; six cards in 2 columns (pairs:
   bufferbloat|dual-stack, PMTU|routes, NIC|WiFi). Shrink the window: cards restack to 1 column, no horizontal
   scrollbar.
2. **Bufferbloat**: grade **A+** (green) with sub-line "ping en reposo 10 ms → p95 …" and a **load line showing the
   real measured throughput ↓ ~2.12 Gbps · ↑ ~22 Mbps** with the caveat "la subida la limita el servidor de prueba,
   no juzga tu enlace", plus "se remide solo con la prueba de ancho de banda" and "medido a las hh:mm". (Grade is
   never colour-only — the letter + word are shown; the throttled upload figure is the actual measurement, not a
   hardcoded value.)
3. **PMTU**: **MTU 1492 · MTU reducida por el operador** (amber), sub "MTU del adaptador v4 1500 / v6 1492", and an
   amber **PPPoE signature** line ("Firma de enlace PPPoE: MTU v6 1492 bajo v4 1500 y PMTU 1492 reducida").
4. **Dual-stack / IPv6**: coarse **Doble pila correcta** (green) + signals "global sí · gw sí · dns sí · egreso sí";
   fine Eyeballs **IPv6 sana** (green, **no `V6_TLS_STALL`**); the per-anchor table shows google/cloudflare/wikipedia
   each with v4 and v6 "N ms · TLS ok".
5. **NIC**: active adapter = **Marvell**, bus **PCI**, media **conectado**, driver **… 4-17-2023 · vigente** (green,
   NOT flagged — 2023 is within 3 years), counters green (0/0). In **"Drivers de red instalados"** the disconnected
   **Realtek GbE (…2019)** appears with a **DESACTUALIZADO** badge. (No problem banner — problemCode 0.)
6. **WiFi**: honest empty state — **"radio encendido, sin asociar · N APs visibles"** (neutral, not an error); a
   channel histogram (ch 2, 10 among others) and an amber **2.4 GHz overlap** line (channels off 1/6/11).
7. **Identity strip → Proveedor**: ISP "Total Play…", ASN "· AS17072", "salida AS17072"; **Origen "vía cymru+rdap"**
   with an **"Base ASN local: ausente"** chip (MMDB pending download, EXPECTED ABSENT); **Túnel / VPN** row reads
   **"Sin túnel en la ruta por defecto"** (green) — never "Sin comprobar".
8. **CGNAT**: on this uplink no badge is expected (not CGNAT). If one shows, hover it: the tooltip must name the
   concrete criterion(s) — a/b/c — never a bare "CGNAT".
9. **Adapter y rutas**: active adapters listed with per-family MTU (Marvell 1500/1492 flagged amber for the
   mismatch), the default routes (0.0.0.0/0 → 192.168.1.1), and **no conflict banner** (single default route).
10. **DNS table** (regression): edit the resolver list in Configuración and save — latency/state land on the right
    rows by IP, never shifted.

## (d) X+1c work-list (interference surfaces, all handoffs already exist)

Build under a second section (or the interference card X7.md(c) wants); relocate the "Diagnóstico profundo" button
there (see deviations). All fields are `volatile` on `MainController`.

| Surface | Handoff | Doc | Notes |
| --- | --- | --- | --- |
| TLS interception verdict | `lastInterference.tls()` (`TlsInspect.Verdict`) | X6.md §5 | `overall` + `flaggedHosts` |
| Root-store audit | `lastInterference.roots()` (`RootStore.Audit`) | X6.md | `userInstalled`, `suspicious`, `expired`, LM/CU totals |
| Proxy / PAC / WPAD | `lastInterference.proxy()` (`ProxyConfig.ProxyState`) | X6.md §5 | `wpadResolves`, `pacProbe` |
| Service health | `lastInterference.services()` + `NetServices.stoppedButShouldRun` | X6.md §10 | pass `Wifi.capture().present()` |
| ETW capability | `lastInterference.etw()` (`Etw.EtwCapability`) | X6.md §11 | `available` / `reason` |
| WFP block summary | **PENDING X7b** — only `lastDeepDiagnosis` (engine-open one-liner) exists | X7.md §13 | grow `showDeepResult` into it when X7b ships; do not hunt a handoff that isn't there |

Also outstanding (noted by X+1a, not in this stage): a per-resolver DNS-security breakdown in the DNS card beyond
the weakest-link strip pills.

## (e) Pending / deviations

- **"Diagnóstico profundo" button left in the title-bar** (as X+1a placed it). X7.md(c) wants it beside the
  interference card, which X+1c builds — moving it now would orphan it. Pending X+1c.
- **Adapter/route handoff added** (`lastAdapters`, `AdapterFacts.Snapshot`): the X+1a work-list flagged this as a
  decision. Cached because the route/PMTU/tunnel cards all consume one snapshot; captured once off-thread.
- **`AdapterFacts.Nic.ifIndex`** was added (backend) to make the T4 route→adapter join exact rather than guessing
  from the gateway — a VPN holding the default route would otherwise false-negative. Reported for audit.
- **Bufferbloat colour ramp** collapsed to the palette's 3 semantic tiers (A+/A/B green, C amber, D/F red) since the
  doc's "B lime / D orange" have no palette tokens; the grade letter carries the fine distinction.
- **Out-of-scope threading smell (not touched):** `MainController.runTrace()` mutates the dashboard directly, and it
  is invoked from `onBandwidthDone()` which runs on the bandwidth pool thread (not the FX thread) on first
  completion. Pre-existing (unchanged since ≤X+1a); flagged, not fixed — it is probe scheduling, outside the
  allowed touches.
