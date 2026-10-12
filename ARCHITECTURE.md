# Network composition

The application lives in `mx.nexus.diagnosis` and is layered as DATA ← COMPONENT ← ORCHESTRATOR:

| Package | Responsibility |
| --- | --- |
| `data` | Network values and composed state: `Ip`, `Prefix`, `Mac`, `AssignedIp`, `Dns`, `Endpoint`, `Adapter`, `Segment`/`Anchor`, `Device`, `Route`, `Hop`, `Neighbor`, `PublicIdentity`, `Wan`, `WanPath`, `Computer` and measurement results. Presets are constants of their data class. `data` imports no other application package and performs no I/O. |
| `component` | Diagnostic components (checkers, probers, validators, testers) and the aggregators that turn observations into data: `DnsCheck`, `DnsGuard`, `Traceroute`, `WanValidator`, `Topology`, `NetworkMap`, `DeviceInventory`, `Bandwidth`/`Iperf3`, `LanMonitor`, `DeepDiagnosis`, `NetConfig`… Components depend on `data`, `support` and `nativebridge`, never on `orchestrator` or `ui`. |
| `orchestrator` | `Orchestrator` (task scheduling, exclusivity, publication guarantees), `Monitoring` (which component runs when, network-context restarts), `NetworkDiagnosis` (canonical inventory and immutable `Computer` publication) and `MetadataRetries`. |
| `support` | `Threads` (the only thread factory), `Json`, `Text`, `Hex`, `Hmac`, `BoundedCache`. |
| `nativebridge` | Windows FFM bindings, including the COM runtime (`Com`) and WMI (`Wmi`). `ForeignFeature` registers every downcall for native-image and is the only class allowed to read `mcp` (the record graph to register). |
| `helper` | The elevated helper process and its authenticated pipe protocol (IP configuration and adapter-driver writes). |
| `config` | `NexusConfig`, the waterconfig specification of every editable setting. |
| `ui`, `report`, `mcp`, `boot` | Presentation, PDF/report rendering, the local MCP endpoint and process startup/installation. |

`mcp` exposes the running window through authenticated loopback HTTP on port 1032. It reads the existing controller/report/network state, dispatches UI operations on JavaFX and calls the same component evaluations. Explicit jobs are bounded and retained separately from automatic dashboard evidence. IP/DNS plans, revalidation and driver-helper responses are shared with the UI; no second adapter-write implementation exists. `McpTypes` declares the record graph registered for native serialization. Connection and tool contracts are in [MCP.md](MCP.md).

## Domain and evidence

`Computer` owns one `Link` per adapter: the `Adapter`, its attached `Segment`s and its `WanPath`s. An `Adapter` owns assigned addresses (`AssignedIp`: address, prefix length, DAD state and origin), DNS servers, routes and interface facts. A `Segment` identifies a network by adapter and observed path, independently of its display anchor; the `Anchor` is a `Prefix` when the mask is known, an `Ip` when only a router address is known and absent for VPN roots or transit gaps. It owns discovered `Device`s and child relationships. A `Device` owns observed addresses, MAC, identity, services and presence.

`Ip` is the single address type for IPv4 and IPv6, public or local, with one scope classification (unspecified, loopback, multicast, link-local, shared/CGNAT, private RFC 1918/ULA, reserved/documentation, global). `Prefix` performs every mask, containment and broadcast calculation; `Mac` every MAC parse/validity/OUI decision. Literal parsing never resolves names, rejects leading zeros in IPv4 and produces canonical RFC 5952 text, which is also what Windows receives.

One rule per selection: `Adapter.source` picks a same-family source for a destination (longest prefix, matching scope, preferred over deprecated, never tentative/duplicate); `Adapter.localV4` picks the local IPv4; `AdapterFacts.primary` (real default routes only), `effective` (paired /1 routes included, primary fallback) and `owner` (strict) select adapters. Identical private IPs on different adapters or VPN paths are different observations. A global IPv6 address can be assigned directly to a LAN device; it does not imply an additional NAT mapping. Unknown metadata remains unknown.

## Orchestration and concurrency

`support/Threads` creates every application thread:

| Role | Threads | Work |
| --- | --- | --- |
| `nexus-light` | 1 | Every timer and low-impact task that never blocks for long: adapter/LAN snapshots, counter deltas, the 500 ms event-log tick, budget cut-offs. Measured below 3 % busy. |
| `nexus-heavy` | 12 | Periodic high-impact tasks, one round in flight per task: ping, Hot visor, gateways, DNS checks and security, dual stack, identity, WAN validation, local/upstream topology, PMTU, interference, deep diagnosis, Wi-Fi and NIC inventory, event 4199 polling. |
| `nexus-trace` | 1 | Traceroute, so inventory and other heavy tasks cannot starve the startup trace. |
| `nexus-job` | 4 | User jobs that park a thread (adapter settings up to 90 s, IP configuration, reports). |
| `nexus-fanout` | ≤128, idle expiry 30 s | Parallel I/O inside components through bounded views (`Threads.fanout(n)`): sweeps, hops, enrichment, port scans, TLS hosts; one shared 16-permit view bounds blocking DNS lookups (`DnsCheck.resolve`). |
| Dedicated | — | Bandwidth run (virtual: interruption closes its sockets), iperf3 stream pumps and the bufferbloat sampler (timing accuracy), ETW consumer, COM STA (`nexus-com`), the single instance-guard wait, MCP requests, setup and helper threads. |

`Orchestrator` tasks carry a name, impact, period from `NexusConfig` and an action receiving a run context. A round publishes only while its generation and the selection epoch are current; stopping or restarting a task interrupts a started round and discards a queued one. Bandwidth and the load tool suspend non-essential tasks centrally (and interrupt their in-flight rounds); Hot visor holds ping. Start-up is staggered over the first seconds and deferred rounds resume staggered. The lock order is publication → task → topology → `NetworkDiagnosis`; no native I/O runs under the publication lock and only the JavaFX thread changes controls. Closing stops MCP, the orchestrator and `Threads` with bounded waits.

`ProbeCoordinator` shares equivalent in-flight measurements and a short monotonic freshness window. Keys include source/interface, destination, protocol and parameters; TTL-limited traceroute, DF/PMTU and baseline/load samples are distinct experiments. Failed acquisition remains retryable and a waiter abandoning its request never cancels a measurement another consumer needs. Normal pings share up to 100 ms of freshness; jitter, traceroute, DF/PMTU and bufferbloat samples stay independent.

Metadata retries use separate freshness for successful names and incomplete service details. An existing hostname must not suppress printer/service retries. Partial rounds preserve known facts; refreshed metadata alone never counts as a missing device scan.

## WAN validation

`WanValidator` is the only WAN discoverer and correlates each WAN itself, continuously. Every round, per connection, it keeps 24 source/interface-bound UDP flows (four rotated per round) and runs: a STUN check (the public mapping), a TTL-limited trace on the same UDP 5-tuple (a checksum-compensating STUN padding attribute identifies each TTL wave in ICMP time-exceeded quotes, full quotes also validate the transaction nonce; waves are sent in bursts of six to stay under router ICMP rate limits), and a final STUN check. A route ends at the first missing or differing hop and at the first CGNAT/public hop, so ISP routers never become WAN branches. When no UDP trace passes the first hop, an ICMP echo trace towards the STUN destinations still discovers branches but never pairs them with a public IP.

A `Wan` is one validated pair: connection, private route hop (absent when unobservable), branch, public IP, flows and the validation time. It lives while its private route hop answers: the validator echoes hops that no trace saw, and three missed rounds make the branch router unresponsive, which retires the WAN and its branch. A changed public IP replaces the old one in place; partial or silent rounds never remove anything; a context change resets everything. There are no historical or provisional states. Public IPs never create map nodes and are never paired with private routes by ordering or IP equality. `WanPath` aggregates one connection (`sufficient`, `multipleEgress`).

`NetworkMap` retains routes that precede local inventory and complete chains across partial rounds; `Topology` inventories those canonical IDs and explicitly configured LANs. New scopes queue one immediate scan after an in-flight scan, without overlap. Route replies refresh only their responding router.

Winsock FFM calls capture `WSAGetLastError` in the same downcall before JVM transitions can overwrite it. UDP, ICMP capture and DHCP share this mechanism and its native-image registrations. See [JDK Linker call-state capture](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/lang/foreign/Linker.Option.html).

## Routed VPN device diagnosis

Local NIC inventory, PPP assignments, remote VPN networks, physical upstream networks and carrier traces have separate acquisition scopes, including the interface index. A five-second local inventory refresh cannot retire a remote LAN acquired by the slower upstream loop. When a primary remote LAN is composed into its VPN node, only that LAN's actual scan ages its devices. Three missed scans mean `UNRESPONSIVE`, not a verified disconnection. New service replies restore presence; cached names alone do not.

Device actions carry their connection ID through the shared table, Home and local-load view. `Adapter.source` selects a same-family source on that adapter and the selection rejects a vanished adapter, missing family, conflicting IPv6 scope or ambiguous duplicated source IP. Ping monitoring retains the adapter GUID as well as its index. TCP scans bind the chosen source; IPv4/IPv6 WoL uses the per-interface datagram implementation. IPv6-only rows remain actionable without placing an IPv6 address in the IPv4 column.

Remote identity uses source-bound PTR and unicast NBSTAT, including the response's UNIT_ID when it is a valid unicast MAC. SNMP associates the queried device address with its remote interface index (`ipAddressIfIndex` or IPv4 `ipAdEntIfIndex`), reads that interface's `ifPhysAddress`, then reads at most 32 IPv6 IP-MIB entries inside one service timeout. These are device-announced values, not local ARP guesses; advertised IPv6 does not establish reachability through the selected VPN.

IPv6 VPN discovery never enumerates a /64. Candidates come from explicit /128 destinations, host routes, matching-interface neighbors and retained targets, bounded to 254 addresses and eight windows; IPv4 keeps the eight-window/254-host limits. WoL can submit IPv4 unicast and a broadcast only with a known prefix, or IPv6 unicast; packet submission is not proof of power-on.

`Traceroute.path` returns separate immutable legs. The carrier leg uses the RAS outer endpoint and its physical adapter; the tunnel leg uses the VPN source toward the requested destination. Each leg restarts TTL at one and physical TTLs are never added to tunnel TTLs. TCP fallback probes seven services concurrently under one device timeout, limited to 16 host groups (112 sockets).

Protocol references: [NBSTAT response, RFC 1002 §4.2.18](https://www.rfc-editor.org/rfc/rfc1002.html#section-4.2.18), [IP-MIB, RFC 4293](https://www.rfc-editor.org/rfc/rfc4293.html), [IF-MIB, RFC 2863](https://www.rfc-editor.org/rfc/rfc2863.html), [ARP, RFC 826](https://www.rfc-editor.org/rfc/rfc826.html), [PPP, RFC 1661](https://www.rfc-editor.org/rfc/rfc1661.html).

## Diagnostic egress selection

The adapter information panel owns one exclusive latch. No adapter is selected at startup; clicking an adapter selects its GUID, and clicking it again restores automatic routing. It is independent of the selected device/network in the map and is not persisted.

`Diagnostics` resolves source addresses and interface indices from the current adapter snapshot. A missing adapter, absent family, duplicate source or conflicting IPv6 scope produces an unavailable result instead of silently choosing another interface. Windows Strong Host mode restricts a source-bound TCP socket to that source's adapter routes; `requireRoute` rejects weak-host configurations where source binding cannot guarantee egress. UDP additionally uses the native per-interface transport. No Windows routes, metrics, adapter state or firewall rules are changed.

Changing the latch invalidates shared measurements, cancels scans and traces and restarts monitoring. Bandwidth finishes closing its sockets and bufferbloat sampler before a pending selection is applied. DNS resolution, DNS security, ICMP, traceroute, PMTU, bandwidth, TLS, identity and active discovery use the selected origin. `Http` supplies bounded short responses and a streaming bandwidth body with scoped name resolution, Host/SNI and certificate verification, framing, deadlines and cancellation. Root certificates, proxy configuration, ETW and bridge policy remain system-wide evidence.

## Native bindings

The application calls Windows directly; it runs no PowerShell. `nativebridge/Com` owns one STA thread with `CoCreateInstance`, vtable invocation with cached downcall handles per signature, BSTR, VARIANT and SAFEARRAY handling; a task's deadline counts from its start and a stuck task hands the queue to a fresh apartment. Elevated processes ignore per-user (HKCU) COM registrations. `nativebridge/Wmi` queries, invokes methods with input parameters, modifies and deletes objects in `ROOT\StandardCimv2` and `ROOT\CIMV2` with deadlines; operation options such as `PolicyStore` travel in the `IWbemContext`, as the cmdlet parameters do. `nativebridge/NetTcpip` writes addresses, default routes, IPv4 DHCP and the IPv6 temporary-address policy through the NetTCPIP CIM classes (`MSFT_NetIPAddress`, `MSFT_NetRoute`, `MSFT_NetIPInterface`, `MSFT_NetIPv6Protocol`), the provider behind `New-NetIPAddress` and `Set-NetIPInterface`, choosing the active or persistent store per operation; static DNS lists are set or cleared with `SetInterfaceDnsSettings`. No `netsh` process is involved.

`AdapterDriver` reads advanced properties from the adapter's driver key and `Ndi\Params` (labels resolved with `SHLoadIndirectString`), reproduces the editability rules (choices, base-10 numeric ranges/steps, text limits, optional/uppercase, read-only reasons) and captures the adapter report through WMI and SetupDi. A write is one transaction in the elevated helper: everything is validated first, each item re-checks its current value, writes are recorded before they happen, verified, optionally followed by a `DIF_PROPERTYCHANGE` restart, and rolled back in reverse on failure. The transaction survives a GUI exit and the GUI stops waiting after 90 s. `BridgeAudit` reads bridged/shared connections from the connection flags and IP forwarding from `MIB_IPINTERFACE_ROW` (default compartment only).

## Installation, startup and resource bounds

`packageSetup` builds `build/dist/NexusDiagnosis-Setup.exe` and a payload-free `uninstall.exe` from `src/main/native/setup.c`; both carry a `requireAdministrator` manifest, so installing, updating or uninstalling asks UAC once. Setup extracts the LZX-compressed core into `%ProgramFiles%\NeXus Diagnosis\.setup` (administrator-only, never `%TEMP%`), verifies its SHA-256 and runs `NexusDiagnosis.exe --install=<uninstaller>`. That JavaFX window (`ui/screens/SetupScreen`) closes the running instance through an administrator-only quit event, atomically replaces the executable, its JavaFX DLLs (`runtime\`) and `uninstall.exe`, then registers natively: the scheduled task `\NeXus\NeXus Diagnosis` through the Task Scheduler COM API (interactive token, highest privileges, normal priority, no execution time limit), Start-menu/desktop shortcuts through `IShellLinkW` (never written through a junction) and the Apps & Features registry entry. Uninstall removes those registrations; configuration and logs are kept.

Only the Program Files copy may start through the task (`IRegisteredTask::Run`): an unelevated launch activates an existing window or runs the task (no UAC) and waits for the GUI; any other copy falls back to UAC and forwards its `-XX`/`-D` runtime options. System paths come from Windows known folders, never from environment variables a non-elevated process can redefine. JavaFX DLLs load from the executable's own `runtime\` folder.

One GUI instance is allowed per Windows session. A startup marker covers the UAC/task handoff, and a restricted activation event lets an unelevated launch ask the elevated GUI to restore and focus itself; one thread waits on both the activation and quit events. A denied UAC request produces one native Windows message and no retry.

Graal builds inside `build/native/image`, a compiler-only output directory, and publishes only `build/native/nativeCompile/NexusDiagnosis.exe`. Packaging depends on successful compilation/publication and cannot wrap an older image after a failed build. The runtime heap is capped at 256 MiB and its young generation at 32 MiB through `gradle.properties`; the native image uses the BySpaceAndTime Serial GC policy. Idle fan-out threads expire after 30 s. ASN, RDAP, reverse-DNS and router-name metadata use the same bounded LRU container.

## Configuration

`config/NexusConfig` declares every editable setting with [waterconfig](https://github.com/SrRapero720/waterconfig) and persists it as `%APPDATA%\nexus-diagnosis\settings.toml` (TOML, one table per group, a description and the limits of every value). Defaults live in code and reference the data presets. Each group is a holder of volatile fields; drafts copy a group, validate single-field and cross-field rules with Spanish messages, and apply under one lock so readers never see a half-applied group. Persisted changes are saved by waterconfig's worker; the window warns when a save is still pending after six seconds. An invalid value resets its field, and a group that breaks its own rules returns to its code defaults. Only the GUI process registers the file; helper, smoke and tests use code defaults. The MCP token also lives in `%APPDATA%\nexus-diagnosis`; logs, crash reports and helper logs live in `%LOCALAPPDATA%\NexusDiagnosis`.

## Automatic traceroute lifecycle

Diagnostics start once the window is shown. Traceroute has its own worker so inventory cannot starve its startup. Its generation follows explicit configuration/interface/mode changes, while the initial topology publication does not discard the first measurement. Real route changes schedule a fresh trace; failure, cancellation and completion release the active state and update the UI. Returning from a NeXus tool or finishing bandwidth resumes deferred work without another button press. Bandwidth only runs when the user or MCP requests it.
