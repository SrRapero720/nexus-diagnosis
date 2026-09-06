# Code quality and performance review — 2026-09-04

## Scope and architecture

Reviewed the Java/Gradle build, diagnostic scheduling, TCP scan lifecycle, shared JSON codec, HTTP bandwidth measurement, TLS trust setup, Wi-Fi aggregation, topology discovery, and report/UI consumers. This is a targeted cross-cutting review, not a line-by-line audit of every native binding or a native release certification.

The existing structure is suitable for this desktop utility: Windows bindings provide evidence, network probes measure it, data models carry results, and report verdicts are shared with JavaFX. `ProbeLoop` already rejects obsolete publications and prevents overlapping rounds. Fast monitoring, DNS, enrichment and elevated diagnosis have separate executors. These boundaries should be retained.

The working tree already contained the TCP, JSON and Wi-Fi aggregation changes below, together with the first version of this review. They were preserved and included in validation. This pass added the HTTP, TLS, snapshot and Wi-Fi presentation changes. No branch switch, commit or release was performed.

## Implemented changes

| Area | Observed problem | Result |
| --- | --- | --- |
| TCP scan shutdown | `shutdownNow()` discarded queued workers whose counters were required to complete scan futures. | Cancel scans, close their sockets and let queued workers exit through their completion accounting. Serialize admission against closure. |
| TCP probe failures | Socket construction occurred outside the protected probe block; a construction exception could leave a scan unfinished. | Count the port as an error, release any allocated socket and continue the remaining ports. |
| TCP configuration | Timeout defaults and bounds duplicated `Timing.PORT_TIMEOUT`; concurrency was recovered by casting the executor. | Use the shared timing definition and retain validated concurrency directly. |
| JSON codec | Java numeric parsing admitted forms such as `+1`, `01` and `1.`; strings admitted raw controls and signed Unicode escapes. | Validate number grammar and escaped characters, reject non-finite numeric results, retain exact `long` parsing. |
| Wi-Fi aggregation | Full scan and BSSID validation repeated for each displayed channel. | Group emitters once per overlap map, union only adjacent channel groups, and share filtering for co-channel/overlap/contention. |
| BSSID validation | Each identity required splitting the address and compiling up to six regular expressions. | Validate the fixed address layout directly and extract the same four central octets. |
| HTTP bandwidth | Redirect/error bodies counted as downloaded data; each repeated request allocated another 64 KiB buffer. | Accept only 2xx responses and reuse one buffer for the whole measurement. |
| HTTP cancellation | A body arriving after cleanup could overwrite the cleared stream reference. Worker and caller also started their budgets separately. | Atomically reserve a terminal stream state, close late arrivals, and use one absolute deadline including executor startup. Sample throughput before cleanup. |
| TLS trust | Trust managers were created twice at startup and trust anchors rebuilt for each cacerts root recovery. | Capture managers, baseline and anchors together once, reuse immutable anchors, and reuse `Hex` for fingerprints. |
| Snapshot ownership | `PingStats` exposed its array; report records retained mutable lists, including nested topology devices and source DNS lists. | Copy ping arrays at both boundaries and freeze every list in the 26 report records containing collections. Freeze the outer topology snapshot as well. |
| Wi-Fi presentation | AP consolidation repeated for the picker, selected signal and AP list. Channel visibility also recalculated channel load. | Consolidate APs once per accepted update and reuse them across tabs. Calculate channel load once per band and reuse it as co-channel occupancy in 5/6 GHz. |

Collection changes enforce snapshot isolation; no existing production consumer was found intentionally mutating these report lists. They should not be interpreted as proof of previously observed report corruption. `List.copyOf` can reuse an already immutable list; ping copying costs one small array copy on publication and one per consumer read. `ReportCollector` reads its accessor only once. Null still denotes an unmeasured report section; a measured section uses non-null lists, including empty lists when appropriate.

TCP scope remains private observed/on-link IPv4, ports remain 1–65535, concurrency remains 1–64, and timeout remains 500 ms by default within 100–2000 ms. Wi-Fi still treats channels fewer than five positions apart as overlapping in 2.4 GHz and reports only co-channel occupancy in 5/6 GHz. Alias grouping remains heuristic and retains the existing invalid/multicast exclusions. JSON keeps its depth limit of 16 and the transport's existing payload limits.

For HTTP, the overall measurement budget includes connection, headers and body reads; the configured connection timeout can finish a stalled connection earlier. The existing 50 ms minimum for another request and 250 ms progress cadence remain in place. TLS retains its connection, handshake and total-round limits, hostname checks, Windows-store comparison and existing no-revocation root-recovery policy. Trust is still captured for the process lifetime, as the existing TLS factories already did. Portable paths and native packaging settings are unchanged.

## Evidence

Before implementation, regression tests reproduced both unfinished TCP futures and eight JSON acceptance failures. The focused suites passed after correction, including existing helper, network configuration, Nexus model, Wi-Fi and report coverage. Additional Wi-Fi cases exercise aliases on adjacent channels, band separation, invalid channels and every BSSID character position.

The starting working tree passed its complete suite (521 tests). New regression tests then reproduced acceptance of HTTP 302/404/503 bodies and mutable ping/report snapshots. Focused tests passed after correction, including local HTTP interruption/timeout/recovery, TLS/Windows trust, the entire report suite, and Wi-Fi selection freshness and stale-update rejection.

Final validation: `gradle removeSemicolonSpace compileJava test --warning-mode all` completed successfully in 79 seconds: 78 suites, 529 tests, 525 passed, 4 skipped, no failures or errors. No Gradle deprecation warnings were emitted and `git diff --check` passed. The complete run is logged in ignored `build/review-final.log`. `CHANGELOG.md` remains unstaged and `MEMORY.md` remains ignored.

A local synthetic comparison used the original and updated `WifiState`, 120 Wi-Fi announcements over 13 channels, 500 overlap-map evaluations per round, five rounds, and Java 25 with a 256 MB heap. Results were checked for equality. Repeating the existing benchmark yielded 668–680 ms for the last three original rounds and 18–21 ms for the updated rounds (about 32–38 times faster for this isolated workload). This is an indicative in-process benchmark, not JMH or an application-wide speedup. Sources are retained in ignored `build/review/` for local reproduction.

JavaFX tests rendered all three Wi-Fi tabs at widths of 1320 and 560 pixels with synthetic radio data. Captures are in ignored `build/review-wifi/`. This verifies the changed presentation path without relying on the current wireless environment.

## Further considerations

- The large controller coordinates many independent workflows. Extract further responsibilities only around measured contention or cohesive lifecycle ownership; splitting it by line count would add indirection.
- Some raw adapter records expose mutable lists. Defensive snapshots deserve a separate ownership audit covering all native producers and consumers before changing those contracts.
- Native neighbor reads after discovery probes can observe newly warmed ARP/NDP entries. A single snapshot at the beginning of the round would lose that evidence, so those reads were retained.
- Network deadlines, native cancellation behavior and the portable GraalVM executable require integration measurements beyond the isolated Wi-Fi benchmark. No native executable was built for this review.

## Follow-up: startup freeze after bandwidth — 2026-09-05

The previous validation missed the first automatic bandwidth run. The earlier log archive shows the initiating exception at 19:03:34: `Not on FX application thread; currentThread = nexus-probe-1`. `finished()` called `onBandwidthDone()` on its worker; the first completion called `startProbes()` → `restartProbes()` → `restartPing()` → `DashboardView.setPingTarget()` → `updateNotice()`. This mutated the attached scene from a worker, followed by text-layout exceptions and the repeated `Parent.updateCachedBounds` failure reported by the user. The repeated index exception was a consequence, not a port, JSON or report-array index problem.

The same caller chain was observed in the actual IntelliJ `Dev UI` configuration on the failure path: a breakpoint in `onBandwidthDone()` showed `nexus-probe-4`, `FX=false`, `started=false`, and a connection-reset result. Terminal UI updates and monitor resumption now execute together on JavaFX. The common completion entry also dispatches off-thread calls to JavaFX, and a closed-state guard discards queued/late updates and prevents restarting disposed executors. The bandwidth consent, server, duration and automatic cooldown rules remain intact; the cooldown timestamp was cleared only in the debugger to exercise the first-run path.

Regression tests reproduced off-thread control updates and a rejected scheduler submission after closure before the change. They now pass, including a completion queued just before closure. These cases are in `MainControllerBandwidthTest`.

After correction, the actual `Dev UI` startup completed its configured QRO bandwidth measurement successfully. The terminal breakpoint showed `JavaFX Application Thread`, `FX=true`, `firstCompletion=true`, and `ok=true`. After resuming, monitoring produced fresh ping results and a 30-hop trace, the FX event timer continued firing, and `Scene.snapshot` rendered the live 1320-pixel scene. Opening and dismissing Configuration through the debugger also rendered successfully. The launch log contains no `FATAL`, `Not on FX`, `IndexOutOfBoundsException` or `NullPointerException` entries.

Final follow-up validation: `gradle removeSemicolonSpace compileJava test --warning-mode all` passed in 79 seconds: 79 suites, 532 tests, 527 passed, 5 skipped, no failures or errors, no Gradle deprecation warnings. The log is in ignored `build/ui-thread-full-suite.log`. Native Windows Computer Use capture failed with `SetIsBorderRequired` / `0x80004002`; that environment issue was recorded in ignored `MEMORY.md`, and its control runtime was reset. Live application verification used IntelliJ debugging and JavaFX rendering, not Windows mouse/keyboard automation.
