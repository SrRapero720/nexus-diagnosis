# Stage X+1a — Making the dashboard honest

UI-only stage. Removes every fabricated placeholder that looked like a measurement, drives the DNS security
pills from the real `DnsGuard.Health` model, wires the "Diagnóstico profundo" button, and consolidates the
typography scale. No engine/backend changes. Suite: 116 tests (111 pre-existing + 5 new), 0 failures.

## (a) What was wired (file pointers)

- **DNS security pills ← `DnsGuard.Health`.** New GUI-free mapping `ui/DnsPills.java` (no javafx imports) maps
  each `Health` field to a `State {GOOD, BAD, AMBER, NEUTRAL}`. `ui/DashboardView.java` paints it:
  - Per-resolver grid pills (DoH/DoT/DNSSEC/Fugas) are keyed by resolver **IP** in `dnsRowPills`
    (`Map<String,RowPills>`), never by row index. Built NEUTRAL in `dnsRow`, updated in `updateDnsHealth`.
  - Identity-strip summary pills (`dnsSecurity()`) show the **worst case across resolvers** (weakest-link),
    reusing `DnsPills.aggregate`.
  - Findings (hijack / divergent / hostsShadowed) render in the row-level **Fugas** pill glyph + tooltip.
  - `ui/MainController.java` `guardSweep` now collects the sweep batch and pushes it in **one coalesced**
    `Platform.runLater(() -> dashboard.updateDnsHealth(batch))` (one runLater per sweep, matched by IP in the view).
- **"Diagnóstico profundo" button** (`MainController.titleBar`): UAC-shield affordance (`I_SHIELD`, amber),
  disabled while running, honest result line via `showDeepResult`. Interim placement = **title-bar action area**
  (next to "Configuración"). **X+1b relocates it beside the X6 interference card**, which does not exist yet.
  `runDeepDiagnosis` now updates the UI on completion; it is still user-initiated only (never at startup/timer).
- **Typography scale** on `ui/Fluent.java` (`SCALE_VALUE/LABEL/TAG/MICRO`), referenced at every text call site.

## (b) Removed decorative values → replacements

| Fabrication (UI layer) | Where | Replacement |
| --- | --- | --- |
| ISP seed `"Nexus Telecomm S.A"` | `DashboardView.infoStrip` | `"Detectando…"` pending; `updateIdentity` shows real ISP or `"Sin datos"` on blank (blank-guard defect fixed — the seed no longer survives a failed probe) |
| ASN seed `"· ASN 34567"` | `DashboardView.infoStrip` | empty until known (`updateIdentity` already honest) |
| Ping big value `"14"` + min/avg/max/jitter `"13/15/17/2"` | `DashboardView.pingCard` | all `"—"` until real pings arrive |
| Ping loss `"0% pérdida"` | `DashboardView.pingCard` | `"— pérdida"` pending |
| Seeded sparkline `{14,13,15,…}` | `DashboardView.pingCard` | seed line removed; empty sparkline until real samples |
| Hardcoded all-green DNS pills (DoH/DoT/DNSSEC/Sin fugas) | `DashboardView.dnsSecurity` | state-driven weakest-link summary from `Health` |
| Name-substring "secure" heuristic (`name contains "isp"/"nexus"`) | `DashboardView.setResolvers` | deleted; pills come from `Health` by IP |

**Others of the same species found:**
- **VPN status `"No detectada"`** (`infoStrip`) — a permanent negative claim with **no VPN-detection engine**
  anywhere (`vpnLabel` was created once and never updated). Neutralized to **`"Sin comprobar"`**. See incidents.
- **Gateway `"192.168…"`** — already gone (grep `192\.168` over `src/main` = empty). Confirmed resolved.
- **Device rows `"En línea"`/green before a probe** — NOT a fabrication: device rows are only ever created from
  `Topology.discover`, and `Topology.sweep`/`pingAll` keep only ICMP-reachable hosts (`reachable(ip)`), so
  "En línea" is a real liveness result. The pre-probe device state is the empty `"Buscando…"` placeholder subnet
  (zero rows). Left as-is. (One latent threading bug noted in incidents.)

## (c) Health → pill mapping (as implemented, `ui/DnsPills.java`)

Per-resolver:
- **DoH / DoT** ← `fromProbe`: `SUPPORTED`→GOOD (green ✓), `REFUSED`/`UNSUPPORTED`→BAD (red ✗),
  `TIMEOUT`→AMBER (⚠ "sin respuesta"), `UNKNOWN`→NEUTRAL (… "sin sondear", never green).
- **DNSSEC** ← `dnssecValidates` + `dnssecEnforces`: both→GOOD; exactly one→AMBER; **neither→BAD**
  (latitude: red, not grey — no end-to-end DNSSEC is a real weakness and matches the on-path :53 interceptor this
  uplink shows). NEUTRAL when not yet probed, detected via `dot==UNKNOWN && doh==UNKNOWN` (the expensive probes
  set DNSSEC + DoT + DoH together, so both-unknown ⇒ the expensive sweep has not run for that resolver).
- **Fugas** ← `hijack||divergent`→BAD (manipulation), `hostsShadowed`→AMBER (local config, not resolver
  manipulation), else GOOD. Findings named in the tooltip ("Redirección NXDOMAIN del ISP", "Respuesta divergente
  (posible manipulación §4.4)", "Sombreado por hosts").

Unknown-state rules: pills start NEUTRAL (glyph `I_MORE` "…", muted); the first DNS cycle is expensive
(`dnsCycle % 5 == 0` at cycle 0), so NEUTRAL lasts seconds to one sweep, not five minutes. Every pill pairs colour
with a **shape-distinct glyph** (✓ / ✗ / ⚠ / …) for colour-blind legibility and carries a Tooltip ending in
`· Última comprobación: hh:mm:ss` from `Health.stamp()`. Grid pills matched to rows by **IP**; a resolver edited
out no longer matches (safe). Aggregation for the strip pills is **weakest-link** (severity
GOOD < NEUTRAL < AMBER < BAD; empty batch → NEUTRAL).

## (d) Typography scale

Java-side size args, on `Fluent`: `SCALE_VALUE=13` (names/IPs/units), `SCALE_LABEL=12` (secondary values/labels),
`SCALE_TAG=11` (tags/stat feet/text pills), `SCALE_MICRO=10.5` (gauge readout captions, subnet sub-text). CSS
tiers (class-side, same numbers): title 15.5 / title-lg 16.5 / sub 11.5 kept in sync — see the scale comment atop
the class block in `ui/nexus.css`. Deltas were ≤±0.5 px (12.5→13 on ISP/subnet label, 10→10.5 on micro captions).
Weight: `.nx-dns-ms` bolded (dim monospace latency, fixed-width cell — safe). Glyph/icon sizes and the canvas
`Gauge` label (11.5, CSS-unreachable) were **excluded** — the gauge label already sits on the 11.5 sub tier.

## (e) X+1b work-list — data available now, no UI yet

All handoffs are `volatile` fields on `MainController` unless noted. Read them off the FX thread only if you copy
the reference first; render via coalesced `Platform.runLater` like `updateDnsHealth`.

| Data | Handoff / source | Doc | Notes |
| --- | --- | --- | --- |
| Bufferbloat grade | `lastBloat` (`Bufferbloat.Result`) | X3.md §7-ext | grade + baseline/down/up bloat ms + p95 |
| Happy-Eyeballs / v6 egress | `lastEyeballs` (`Eyeballs.Report`) | X3.md §8 | feeds dual-stack |
| Dual-stack verdict | `lastDualStack` (`DualStack.Assessment`) | X3.md §8 | |
| **PMTU verdict** | **none — LOG-ONLY** in `startProbes` (`Pmtu.discover` → `LOGGER`) | X3.md (X1.md) | **X+1b must add a volatile handoff or re-run; not cached today** |
| NIC hardware / driver | `lastHardware.primary()` (`SystemInfo.NicHealth`: `NicHardware.NicDevice` + `Iphlp.IfStats` + err/disc rates) | X5.md §9 | |
| WiFi congestion | `lastHardware.wifi()` (`Wifi.WifiState`: link, `coChannel`, `overlap24`, `scan`) | X5.md §12 | |
| TLS interception verdict | `lastInterference.tls()` (`TlsInspect.Verdict`) | X6.md §5 | `overall` + `flaggedHosts` |
| Root-store audit | `lastInterference.roots()` (`RootStore.Audit`) | X6.md | `userInstalled`, `suspicious`, `expired`, LM/CU totals |
| Proxy / PAC / WPAD | `lastInterference.proxy()` (`ProxyConfig.ProxyState`) | X6.md §5 | `wpadResolves`, `pacProbe` |
| Service health | `lastInterference.services()` (`List<NetServices.Service>`) + `NetServices.stoppedButShouldRun` | X6.md §10 | |
| ETW capability | `lastInterference.etw()` (`Etw.EtwCapability`) | X6.md §11 | `available` / `reason` |
| Adapter / route inventory | on-demand `SystemInfo.adapterFacts()` / `Iphlp.adapters()`/`neighbors()` — **no cached handoff** | X1.md | re-capture off-thread |
| CGNAT / ASN identity | `publicAsn`, `egressAsn`, `privateLevels`, `IdentityProbe.offlineAsn()` | X1.md / X7.md | CGNAT badge already wired |
| **WFP block-filter summary** | **PENDING X7b** — no engine data yet; only `lastDeepDiagnosis` (engine-open one-liner) exists | X7.md §13 | do not hunt for a handoff that does not exist |

Additional X+1b UI tasks flagged by this stage:
- Relocate the "Diagnóstico profundo" button beside the interference card (X7.md (c)); grow its one-line result
  into the full WFP block summary when X7b ships.
- Decide the presentation of the aggregate DNS-security summary (per-resolver breakdown / counts) beyond the
  interim weakest-link strip pills — the DNS card, not the strip.
- Consider a VPN-detection engine (or drop the "VPN activa" row): today it has no data source.
