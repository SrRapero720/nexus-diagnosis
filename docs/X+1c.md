# Stage X+1c — Interference diagnosis UI

UI stage. Gives the interference engines (X6 TLS/proxy/root-store/services/ETW) a surface: a new
**"Interferencia"** section under the path section with five cards (TLS interception, root-store audit,
proxy/PAC/WPAD, service health, deep diagnosis), an aggregate headline that cross-links DNS manipulation
findings, and the deep-diagnosis button relocated from the title bar. Suite: **175 tests (131 pre-existing
+ 44 new), 3 environmental skips, 0 failures.**

## (a) What was built (file pointers)

- **GUI-free mapper `ui/InterferencePills.java`** (no javafx imports, like `DnsPills`/`PathPills`; reuses
  `DnsPills.State`). Pure verdict->state/text/threshold logic for every card: `tlsState`/`tlsText`,
  `chainState`, `baselineDiffState`, `suspiciousState`, `userInstalledState`, `expiredState`,
  `rootsOverall`/`rootsText`, `proxyState`/`proxyText`, `wpadState`/`wpadText`,
  `serviceOverallState`/`serviceOverallText`, `serviceState`/`serviceStateText`, `etwState`/`etwText`,
  `deepState`/`deepText`, `headlineState`/`headlineText`, `measuredAt`. Unit-tested in
  `test/ui/InterferencePillsTest.java` (44 tests, covering every verdict's severity classification
  including the calibration-critical cases: ANCHOR_GAP not alarm, baseline-diff neutral, expired neutral,
  WPAD default neutral, ETW unavailable neutral, DECLINED neutral, the headline aggregation).
- **`ui/DashboardView.java`** — the section and all live-update entry points:
  - `interferenceSection()`/`reflowInterference()` — titled section, cached-bucket 2/1-col reflow.
  - Cards: `tlsCard`/`rootsCard`/`proxyCard`/`servicesCard`/`deepCard`; updated by
    `updateInterference`, `updateInterferenceHeadline`, `updateDeepDiagnosis`.
  - Headline VLine: aggregate worst-of(TLS, DNS manipulation) updating on the DNS cadence.
  - Deep-diagnosis button/result injected via `setDeepControls(Button, Label)`.
- **`ui/MainController.java`** — wiring only:
  - New `volatile long lastInterferenceAt` stamp recorded when `lastInterference` is stored.
  - Coalesced `Platform.runLater` push of `updateInterference` after the one-shot interference probe.
  - DNS guard sweep now also pushes `updateInterferenceHeadline` on every cycle.
  - Deep-diagnosis button relocated from title bar to interference section via `setDeepControls`.
  - `showDeepResult` simplified to delegate to `dashboard.updateDeepDiagnosis`.

## (b) Calibration rules

| Verdict / bucket | Severity | Reasoning |
| --- | --- | --- |
| TLS CLEAN | neutral (green) | No interception detected |
| TLS ANCHOR_GAP | caution (amber) | Inconclusive — anchor missing from JDK cacerts but probably legitimate; NEVER alarm |
| TLS DISTRUSTED_BY_WINDOWS | neutral | Rare informational note per X6.md |
| TLS INTERCEPTED | alarm (red) | Real interception with evidence (anchor named, criteria fired) |
| TLS UNTRUSTED_INTERCEPTOR | alarm (red) | Chain rejected by both stores |
| TLS UNREACHABLE | neutral | Cannot measure, never inferred |
| Root baseline-diff | neutral | Legacy Windows/OEM roots not in cacerts (this machine: 25) — NOT a finding |
| Root suspicious | alarm if >0 | Vendor/user-origin/recent/absurd-span signal |
| Root user-installed | alarm if >0 | Strong MITM signal (CU-only root) |
| Root expired | neutral unless also suspicious | This machine: 8 legacy expired roots — normal |
| Proxy enabled | neutral | Factual, not an accusation |
| WPAD autoDetect=true, wpadResolves=false | neutral | Windows default ("Detectar la configuración automáticamente" ships enabled) |
| WPAD autoDetect=true, wpadResolves=true | caution (amber) | Something on the network answers WPAD — who? |
| Service BFE stopped | alarm (red) | WFP dead, connectivity breaks |
| Service auto stopped (not BFE) | caution (amber) | Should be running |
| Service manual stopped | neutral | Legitimate (netprofm, WinHttpAutoProxySvc) |
| ETW available=false | neutral | Expected for every standard user |
| ETW available=true | good (green) | Elevated or Performance Log Users |
| Deep OK | good (green) | WFP engine opened |
| Deep DECLINED | neutral | Legitimate user choice, never error |
| Deep UNAVAILABLE_IN_DEV | neutral | Explains itself |
| Deep FAILED | alarm (red) | Something went wrong |
| Headline | worst-of(TLS, DNS manipulation) | DNS state derives from per-resolver hijack/divergent flags |

## (c) Visual QA checklist

Launch the app (bandwidth test auto-runs at startup; the interference section fills a few seconds after it
completes). Confirm:

1. **Section "Interferencia"** appears under "Ruta y enlace", above the device table; five cards in 2
   columns (pairs: TLS|roots, proxy|services, deep spanning both). Shrink the window: cards restack to
   1 column, no horizontal scrollbar.
2. **Headline**: "Sin interceptación TLS · Manipulación DNS detectada — ver Salud de DNS" (BAD/red) —
   TLS clean + DNS manipulation detected is the real diagnostic picture for this machine.
3. **TLS interception**: overall **Sin interceptación TLS** (green); per-anchor table shows
   google.com/cloudflare.com/wikipedia.org each CLEAN with leaf issuer org and protocol TLSv1.3.
   Each row has a copyable host and a tooltip with the detail.
4. **Root-store audit**: overall **Almacén limpio** (green); "Fuera del baseline (JDK cacerts): 25 —
   informacional, raíces legacy de Windows" in NEUTRAL grey (NOT alarmed); "Caducadas: 8" in NEUTRAL;
   "Instaladas por usuario: 0" in green; "Sospechosas: 0" in green.
   (Note: X6.md reported suspicious=22 from the >20y span rule on a clean box. The mapper trusts the
   engine's classification; if 22 shows instead of 0, the engine's false-positive threshold is the issue,
   not the UI.)
5. **Proxy / PAC / WPAD**: overall "WPAD activo — valor por defecto de Windows; sin respuesta WPAD en
   esta red" (NEUTRAL, NOT amber); WinINET: "directo"; WinHTTP: "directo"; WPAD line: neutral
   "valor por defecto de Windows"; no PAC.
6. **Service health**: overall **Todos los servicios vigilados están en ejecución** (green); BFE listed
   first with "Running (Automatic)" green; netprofm and WinHttpAutoProxySvc show as
   "Running (Manual)" — no fault flag.
7. **Deep diagnosis**: the button with UAC shield appears in the deep-diagnosis card (NOT in the title
   bar). Clicking it under `gradle run` yields "No disponible en modo desarrollo" (NEUTRAL). The ETW
   line reads "Seguimiento profundo requiere elevación" (NEUTRAL informational).
8. **No WFP placeholder** anywhere. The deep-diagnosis card shows only what the button does today.
9. **Title bar**: the deep-diagnosis button and result label are gone; only the config button remains.

## (d) What remains for X7b (WFP summary placeholder)

When X7b ships, the deep-diagnosis card (`cardDeep` in `DashboardView`) grows a WFP section with these
empty-state rules:
- **"Not yet run"** (the elevated helper has not executed `WFP_FILTERS`): a neutral-informational line
  "No se han enumerado los filtros de bloqueo"; the button to run remains visible.
- **"Ran, zero blocking filters"**: a positive finding — "Sin filtros de bloqueo activos" with green
  state, distinguishable from "not yet run". The user's machine MAY have zero relevant block filters,
  and that is a real result.
- **"Ran, N blocking filters"**: per-provider count (provider → block-filter count); capped with
  "mostrando los primeros N filtros".

The handoff field does not exist (no `WFP_FILTERS` opcode response data); do not create one until X7b
ships the filter enumeration engine.

## (e) Pending and notes

- The `suspicious=22` false-positive from X6's `>20y span` rule on this clean machine (noted in X6.md
  as "see the Orchestrator note") is an engine calibration issue, not a UI issue. If the engine reports
  22 suspicious, the UI faithfully renders 22 in red. The orchestrator should decide whether to tighten
  the suspicious rule in a future backend pass.
- The interference headline updates on the DNS cadence via the coalesced runLater path. It is NOT frozen
  at the one-shot interference paint — it re-evaluates on each DNS guard sweep, using the latest TLS
  overall and the current DNS manipulation flags.
