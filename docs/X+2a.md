# STAGE X+2a — Canonical diagnosis report model

The canonical model of a diagnosis: one structured object carrying every measurement the engines produced,
with an honest record of what was NOT measured, serializable and renderable. Built **from engine results, never
by scraping the UI**. X+2b turns it into a PDF behind the same renderer seam; the model does not care.

## (a) Model shape and file pointers

All new code lives in package `com.nexus.diagnosis.report`.

- **`DiagnosisReport`** (`report/DiagnosisReport.java`): the root record plus every section as a nested
  `public record`. Zero `net`/`ui`/JavaFX dependencies — pure JDK types (primitives, `String`, boxed
  `Integer`/`Double`, `List`). Fields, identifiers and JSON keys are English; string **content is Spanish**
  (user-facing, like the UI). Root components, each nullable except `meta`:
  `meta, identity, localConfig, ping, trace, bufferbloat, bandwidth, pmtu, dualStack, hardware, dns,
  interference, topology, log`.
  - Path-quality leaves are **flat top-level sections** (ping / trace / bufferbloat / bandwidth / pmtu /
    dualStack), not nested under a container, so each keeps its own honest `at`. Group them under one
    "Ruta y enlace" heading in the PDF.
  - `hardware` groups NIC + Wi-Fi (they share `lastHardwareAt`). `dualStack` carries the Happy-Eyeballs
    detail (races/legs) because both are measured in the same block at `lastEyeAt`.
  - Each `*State` field is the GUI-free mapper verdict name (`GOOD`/`BAD`/`AMBER`/`NEUTRAL`, or the domain
    enum name); the paired `*Text` field is the Spanish sentence from the same mapper.
- **`ReportCollector`** (`report/ReportCollector.java`): `collect(ReportInput)` builds the tree off the FX
  thread. It never probes or blocks; anything unmeasured is recorded absent. Per-section private builders map
  raw records → DTOs and pull wording from the mappers. `logExcerpt(Path, long, int)` is the bounded log
  reader (package-private, unit-tested directly).
- **`ReportInput`** (`report/ReportInput.java`): the flat DTO bridging `MainController` (which only gathers
  its fields and delegates) and the collector, so the collector is exercised with synthetic data and **no
  test constructs `MainController`**.
- **`JsonReportRenderer`** (`report/JsonReportRenderer.java`): first `ReportRenderer`, hand-written JSON,
  field-by-field, no reflection.
- **`ReportRenderer`** (`report/ReportRenderer.java`): the seam interface + `Rendered` record.
- Live-series carriers published by `MainController`: **`PingStats`**, **`BandwidthResult`**,
  **`LiveTopology`** (with nested `TopoSeed`).
- **`MainController.buildReport()`** (`ui/MainController.java`, just after `node()`): the thin seam that
  gathers the handoff fields into a `ReportInput` and calls `ReportCollector.collect`. Currently unused at
  runtime — X+2b wires it to an export action (off the FX thread).

## (b) Absent vs empty mechanism

- **Absent** = the probe never ran. Each section is a nullable reference in its parent (`null`), exactly like
  the `volatile` handoffs. In JSON its **key is omitted entirely**. No `Optional` components anywhere.
- **Empty** = the probe ran but produced nothing. The section is present, carries its `at`, and its
  collections are `[]` (e.g. a traceroute that answered zero hops → `"trace":{...,"hops":[]}`).
- Every section record's **first component is `long at`** (epoch-ms). Sources: existing stamps
  (`lastBloatAt`, `lastEyeAt`, `lastPmtuAt`, `lastHardwareAt`, `lastAdaptersAt`, `lastInterferenceAt`),
  per-resolver `DnsGuard.Health.stamp()`, and the new stamps added this stage (`lastPingAt`, `lastTraceAt`,
  `lastBandwidthAt`, `lastIdentityAt`, `lastDeepDiagnosisAt`, `LiveTopology.updatedAt()`).
- Within a **present** section, an unmeasured scalar is JSON `null` (stable key set); only whole sections are
  omitted. This keeps the schema predictable while still distinguishing absent from empty.

### JSON conventions (part of the X+2b contract)

- **Encoding**: UTF-8 output; Spanish accented text is emitted verbatim. Only `"`, `\` and control chars
  `< 0x20` are escaped (`\"`, `\\`, `\n`/`\r`/`\t`/`\b`/`\f`, else `\uXXXX`). `\u`-escaping the whole document
  was rejected: this report is Spanish-heavy, UTF-8 keeps it compact and human-readable. Content type is
  `application/json; charset=utf-8`.
- **Key order** is stable (declaration order; hand-written, no reflection).
- **Non-finite doubles**: JSON has no `NaN`/`Infinity`, so they serialize as `null` (e.g. a failed bandwidth
  run stores `NaN` → `null`). Integer sentinels stay as-is and are documented per field: `-1` = not
  applicable / lost (e.g. `connectMs`, `mtu` 0 = unknown, `mediaConnectState` -1 = no stats).

## (c) Mapper-seam decision and its effect

The Spanish wording lives in three GUI-free mappers — `ui/DnsPills.java`, `ui/PathPills.java`,
`ui/InterferencePills.java` (no JavaFX imports; `PathPills`/`InterferencePills` share `DnsPills.State`).
**Decision (as briefed): widen visibility in place.** The three classes, `DnsPills.State`, and the specific
static members the report needs are now `public`; they stay in `ui`. Not moved: `DashboardView` alone has ~93
usages and the three `*PillsTest` classes rely on same-package access, so a move is pure churn. `report`
imports these GUI-free classes and drags no JavaFX (linking is per-class; the grep sweep confirms no javafx
import in `report/`). **All existing call sites and the pill tests compile and pass unchanged** (DnsPillsTest
5, PathPillsTest 15, InterferencePillsTest 44, all green). Members left package-private (only DashboardView
uses them): `DnsPills.fromProbe/stampTime/latestStamp`, `PathPills.driverOutdated/physicalBus/defaultPathNic/
tunnelInDefaultPath/measuredAt/MAX_DRIVER_AGE`, `InterferencePills.chainState/baselineDiffState/suspiciousState/
userInstalledState/expiredState/measuredAt`.

## How the non-handoff series reach the model (the four traps)

None was solvable with a plain accessor; each is a publication of already-computed data, no probe logic
duplicated:

1. **Ping** — `pingWindow` is mutated on pool threads under a one-in-flight discipline that protects probes
   from each other, not from an outside reader. Fix: at the end of `samplePing` the derived stats + the
   freshly-allocated (non-aliased) `series` are published into a new `volatile PingStats lastPing` (+
   `lastPingAt`). The report never touches `pingWindow`.
2. **Trace** — `traceHops` is cleared on the FX thread and appended on a pool thread. Fix: `List.copyOf` is
   published into `volatile List<Traceroute.Hop> lastTrace` (+ `lastTraceAt`) from the hop callback, on the
   same thread that appends, so no outside reader races it.
3. **Bandwidth** — the result was painted and discarded. Fix: `finished(...)` publishes
   `new BandwidthResult(dl, ul, jitter, true, "")` and `failed(...)` publishes an honest failed state
   (`NaN`s + reason) into `volatile BandwidthResult lastBandwidth` (+ `lastBandwidthAt`).
4. **Topology** — enrichment (OUI + reverse-DNS + device-kind) merged only inside `DashboardView` on the FX
   thread; reading it back would be UI-scraping. Fix: `LiveTopology` (thread-safe concurrent map keyed by
   cidr) is updated at the **same two points that feed the UI** — the `addSubnet` upsert and the enrich
   completion — so the report shows the same enriched devices as the screen, including online/offline liveness
   mirrored from the rescan.

Identity/metadata additions in the same volatile-handoff pattern: `factsHost` (hostname) and `lastIdentityAt`.

## (d) X+2b contract

- **Renderer seam** (implement this, nothing else): `report/ReportRenderer.java`
  ```
  interface ReportRenderer { Rendered render(DiagnosisReport report); }
  record Rendered(byte[] bytes, String filename, String contentType) {}
  ```
  The PDF renderer is a second `ReportRenderer`. No registry/discovery/config — pick the impl at the call
  site. Suggested filename pattern (JSON impl): `nexus-diagnosis-yyyyMMdd-HHmmss.<ext>` from `meta.at()`.
- **Entry point**: call `MainController.buildReport()` off the FX thread (it only reads volatile handoffs; it
  never probes), then hand the `DiagnosisReport` to the chosen renderer. Wire the export button/action here.
- **Absent vs empty**: honor it in the PDF — omit a section whose reference is `null`; render an empty-but-
  measured section with its timestamp and an explicit "sin resultados" note, never conflate the two.
- **Wording sources**: reuse the model's `*Text`/`*State` fields verbatim (they already come from
  DnsPills/PathPills/InterferencePills). Do **not** re-derive wording or read JavaFX nodes.
- **Suggested pagination** (tables vs prose):
  - **Tables**: `localConfig.adapters`, `localConfig.routes`, `trace.hops`, `dns.resolvers`,
    `interference.chains`, `interference.services`, `interference.roots.suspiciousCerts`,
    `topology.subnets[].devices`, `dualStack.races`.
  - **Prose / stat tiles**: `meta`, `identity` (with `cgnatReasons` as a bulleted list),
    `ping`/`bufferbloat`/`bandwidth`/`pmtu` summaries, `hardware.nic`/`hardware.wifi`,
    `interference` headline + proxy/WPAD/ETW/deep lines.
  - `log` is a fixed-width monospace excerpt; state that it is the tail of the active log.

## (e) Pending / decisions for the Orchestrator

- **App version omitted** (`meta.version == null`, key still emitted as `null`). No runtime version constant
  exists (`NexusDiagnosis` has only `NAME`). Clean wiring recipe for X+2b: add a `processResources`
  `filesMatching('version.properties') { expand(version: project.version) }` writing a single
  `version.properties`, register `version\\.properties` in
  `src/main/resources/META-INF/native-image/nexus-manual/resource-config.json`, read it once at startup.
  Not done here to keep the build untouched (`expand` would otherwise choke on `${sys:...}` in `log4j2.xml`;
  it must be scoped with `filesMatching`).
- **Public IP literal & RDAP ISP label are not retained.** `IdentityProbe.identity()` is discarded today
  (only `publicAsn` is kept). The identity section therefore uses `publicAsn.name()` as the ISP and carries
  ASN number/prefix/country, but not the customer's public IP string. For an ISP support desk the literal is
  valuable; adding a `lastIdentity` handoff (same volatile pattern, set where `publicAsn` is set) is a small
  follow-up. Flagged for a decision — deliberately not improvised into the sanctioned four-item retention set.
- **Dual-stack has no separate stamp**: it shares `lastEyeAt` because it is computed atomically with Eyeballs
  in the same block. A separate `lastDualStackAt` would be dead-equal, so it was intentionally not added.
- **Log excerpt bound**: last **64 KB** of `<nexus.logdir|logs>/<nexus.logfile|nexus-diagnosis>.log`, read as
  UTF-8 via a shared read `FileChannel` (tolerates log4j holding it open and tolerates it missing → section
  absent). If the tail starts mid-file it is advanced to the next newline; `truncated`/`totalBytes`/
  `includedBytes` are reported so the reader knows it is an excerpt.
