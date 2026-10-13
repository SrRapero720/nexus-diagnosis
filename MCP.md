# Nexus MCP

The installed Nexus application starts a Streamable HTTP MCP endpoint at `http://127.0.0.1:1032/mcp`. It controls that running window and shares its settings, canonical network model, diagnostic report and Nexus screens. Closing Nexus closes the endpoint, forgets every granted access and cancels diagnostic jobs. No Windows service is installed. Helper processes and UI smoke captures do not open a listener.

The listener is local to this PC. A second independent Nexus instance cannot own the same port; the startup error is recorded in `%LOCALAPPDATA%\NexusDiagnosis\logs\nexus-diagnosis.log` and the original endpoint remains unchanged. `%APPDATA%\nexus-diagnosis\.nexus-mcp\connection.json` identifies the endpoint, version and process ID; it contains no credential.

## Authorization

Every MCP session starts without access. Before any other tool the agent calls `nexus_connect` with its `harness` (the client application, for example Claude Code or Codex), `model` (name and version) and `workspace` (the project or folder it is working in). Nexus restores its window and shows **"El agente "<model>" de "<harness>" quiere acceder al MCP de Nexus en el workspace "<workspace>""**, with the MCP client name and version reported at `initialize` as a subtitle, and the call waits for the user's decision:

- **Aceptar** returns `{authorized: true, token, harness, model, workspace, client, grantedAt}`. The session is authorized from then on. The token lives only in memory until Nexus closes; a new session can reuse it as the `token` argument of `nexus_connect` or as an `Authorization: Bearer <token>` header on `initialize` to skip the dialog. An unknown or expired token simply asks the user again.
- **Rechazar**, Esc or a click outside the dialog returns `El usuario denegó tu acceso. Si te pidió conectarte explícitamente, reintenta como máximo una segunda vez.` A session gets at most two dialogs; later calls are refused without asking.

Any other tool called before authorization fails with `Not authorized: call nexus_connect…`. `nexus_connect` waits up to 30 s; if the user has not answered yet it returns `Authorization pending…` while the dialog stays open, and calling it again with the same identity keeps waiting on that same dialog. Granted and denied requests are logged with the declared identity.

Sessions follow Streamable HTTP: `initialize` returns `Mcp-Session-Id`, every later request must send it (400 without it, 404 when unknown, which means re-initialize) and `DELETE` closes it. GET returns 405 because no SSE stream is offered. The endpoint also validates Host and Origin, requires JSON plus the MCP Accept header, rejects oversized requests and advertises typed tool schemas. Supported protocol versions are negotiated during initialization.

## Connect Codex or another local agent

Start Nexus, then run:

```powershell
pwsh -NoProfile -File scripts/connect-mcp.ps1
```

The script verifies that port 1032 answers as Nexus and registers `nexus` (URL only, no credentials) in the user's Codex configuration; an authorization header left by an older registration is removed. New Codex sessions load the connection; on first use the agent calls `nexus_connect` and you accept in the Nexus window. Remove the registration with `codex mcp remove nexus`.

Other MCP clients use the same HTTP URL without headers; the `initialize` instructions and every refused call tell the agent to identify itself through `nexus_connect`.

Configuration details: [Codex MCP](https://learn.chatgpt.com/docs/extend/mcp?surface=cli). Transport contract: [MCP Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).

## Tools

| Tool | Capability |
| --- | --- |
| `nexus_connect` | Identify the agent (`harness`, `model`, `workspace`) and wait for the user's Aceptar/Rechazar; returns the temporary token, or reuses a valid `token` without a dialog |
| `nexus_status` | Compact window/process/network/job summary; `detail: true` includes full adapter and canonical inventory |
| `nexus_network` | Paginated adapters, networks, devices, routes, neighbors, tunnels, public WAN exits, learned PMTU paths, interface flags and counters |
| `nexus_results` | One UI/PDF report section (`meta` by default); `section: "all"` returns the full report |
| `nexus_settings` | Settings grouped like `settings.toml`: every id (`group.field`) with label, value, unit and limits; optional `section` (group) and `keys` (ids) filters |
| `nexus_configure` | Validated live settings changes through `values` (id → value); `persist: true` also saves `settings.toml` and reports `persisted` |
| `nexus_ping` | IPv4/IPv6 ICMP by optional adapter `guid`, samples, sent/received counts, loss, min/average/max and jitter |
| `nexus_traceroute` | IPv4/IPv6 route by optional `guid`; VPN returns separate carrier/tunnel legs and partial hops |
| `nexus_device` | Identify one device via `guid`/`address`, including announced MAC/IPv6 where available, or submit WoL with an observed/supplied `mac` |
| `nexus_evaluate` | DNS, DNS security, dual stack, PMTU, hardware, Wi-Fi, identity/ASN, WAN validation (`wan`), LAN, interference, TLS, root store, proxy, services, deep diagnosis, local/upstream topology, ports, service identification, bandwidth and bufferbloat |
| `nexus_job` | List, poll or cancel a diagnostic job |
| `nexus_mode` | Read or change the actual window to diagnosis or the local load tool |
| `nexus_load` | Eligible physical adapters, actual load-view status, start, intensity change and stop |
| `nexus_adapter` | Addressing/DNS inventory, full advanced driver inventory, protected IP/DNS/IPv6 changes, expected-value driver edits, restart and signed-snapshot restoration |
| `nexus_window` | Read window state and view, show/focus or minimize, switch the diagnosis `view` (`network` or `security`) |

Evaluations use the existing Nexus implementations. `deep` includes WFP, ETW, DHCP and Network Bridge/ICS/forwarding evidence; the window already runs elevated, so it never prompts. `interference` combines TLS, root certificates, proxy, services and ETW availability. PMTU uses the existing configured trace target unless a host is supplied. IPv6 path evidence acquired by the normal monitor is also available in the shared network/report snapshot.

`nexus_evaluate` accepts `host` for DNS/DNS security/PMTU, `address` for ASN, `guid`/`address` for service identity, and `guid`/`address`/port bounds for port scans. Irrelevant parameters are rejected instead of silently ignored. Diagnostics without an explicit connection follow the adapter latch selected in the window; explicit device/adapter actions keep their own connection. See [diagnostic egress selection](ARCHITECTURE.md#diagnostic-egress-selection).

## Compact reads for agents

Start with `nexus_status`, then request only the needed `nexus_network` view: `summary`, `adapters`, `networks`, `devices`, `routes`, `neighbors`, `tunnels`, `wans`, `paths`, `interfaces` or `counters`. Optional filters are `guid`, `networkId`, exact `address`, `family` (`any`/`ipv4`/`ipv6`) and `upOnly`. Network IDs distinguish identical private addresses on different connections. `networkId` applies to network/device/branch queries; address/family filters apply to device addresses, route prefixes, neighbors and path destinations. `detail` adds adapter facts or device evidence.

Responses include `revision`, `observedAt`, `available`, `total`, `offset`, `nextOffset` and `items`. The default page size is 50; the maximum is 200. Continue with `nextOffset` until it is null. These are live reads, not a frozen multi-page transaction: compare revisions and restart a collection if a consistent inventory is required. Reading does not start a network sweep. Raw Windows views are acquired at the time of the call; the revision identifies the accompanying canonical inventory.

```json
{"name":"nexus_connect","arguments":{"harness":"Claude Code","model":"Claude Opus 5.5","workspace":"A:\\dev\\java\\nexus-diagnosis"}}
{"name":"nexus_network","arguments":{"view":"adapters","upOnly":true}}
{"name":"nexus_network","arguments":{"view":"devices","guid":"<adapter-guid>","limit":20,"offset":0,"detail":true}}
{"name":"nexus_network","arguments":{"view":"devices","guid":"<adapter-guid>","address":"192.168.0.60"}}
{"name":"nexus_network","arguments":{"view":"wans","guid":"<adapter-guid>"}}
{"name":"nexus_results","arguments":{"section":"trace"}}
{"name":"nexus_settings","arguments":{"section":"vpn","keys":["vpn.networks"]}}
{"name":"nexus_device","arguments":{"action":"identify","guid":"<adapter-guid>","address":"192.168.0.60"}}
{"name":"nexus_ping","arguments":{"host":"192.168.0.60","guid":"<adapter-guid>","count":3}}
```

`nexus_job` without an ID returns compact summaries; one ID returns that job's full progress/result. Available report sections follow the `nexus_results` schema, including identity, WAN validation (`wans`), local configuration, ping/trace, throughput/bufferbloat/PMTU, dual stack, hardware/LAN, DNS, interference, topology, ports, settings, events and technical log. Empty or null evidence remains explicit. Refresh tool discovery in clients that cached schemas before these tools were added.

VPN MACs obtained from NBSTAT or SNMP are announced by the remote device, not inferred from the PC's ARP cache. SNMP IPv6 addresses identify the same remote interface but do not prove IPv6 reachability. A source-less family or vanished selected interface never silently falls back to Ethernet. `UNRESPONSIVE` means the available probes received no reply; it is not a power/disconnection verdict. The `wans` view pairs each private route hop (null when unobserved) with the public IP the WAN validator confirmed on the same flow (or, behind a router that picks the WAN per destination, on the echo route to that flow's destination) and its `validatedAt`; WAN paths expose `sufficient` and `multipleEgress`. Public IPs are not synthetic devices or physical port counts. Adapter addresses carry `scope`, `origin`, `duplicate`, `preferred` and `interfaceMtu`; IPs, MACs and prefixes travel as canonical strings (a route destination is `network/length`) and missing values are JSON null.

`nexus_device` with `action: "wake"` submits a magic packet using the selected adapter and an observed or supplied MAC. IPv4 may add a directed broadcast only for a known prefix; IPv6 uses unicast. The response confirms submission only. A routed VPN/router, sleeping target's neighbor state and wake-capable NIC must support delivery. The automated VPN validation never wakes real devices.

Bandwidth and bufferbloat run the actual dashboard test once, using its saved server, port, protocol, duration, retries and cancellation. There are no automatic or periodic bandwidth tests. Other explicit evaluation jobs retain their results in the MCP job history; they do not replace unrelated dashboard results.

## Working with jobs and settings

Long evaluations return a job ID immediately. Poll `nexus_job` with that ID until `state` is `completed`, `failed` or `cancelled`. `progress` contains intermediate evidence. `result` contains the evaluation's actual result, including unavailable/declined/failed subsystem states where applicable; completion alone is not a clean-network verdict. Missing numerical evidence is JSON null. Up to four jobs run simultaneously and the most recent 64 are retained in memory. Job history is cleared when Nexus exits.

```json
{"name":"nexus_ping","arguments":{"host":"1.1.1.1","count":4,"intervalMs":500,"timeoutMs":1000}}
{"name":"nexus_job","arguments":{"id":"<returned ID>"}}
{"name":"nexus_job","arguments":{"id":"<returned ID>","cancel":true}}
{"name":"nexus_configure","arguments":{"values":{"ping.host":"1.1.1.1","ping.count":80},"persist":true}}
```

Use `nexus_settings` to discover ids, units and limits. A patch is applied to a copy of each affected group and validated before it is installed; invalid types, unknown ids, duplicate resolver addresses, incompatible timings, odd iPerf durations and other Nexus constraints are rejected. `dns.resolvers` takes `[{name, servers: [IP literal, ...]}]`. With `persist: true` the result waits for the file write and reports `persisted`. Diagnostic resolver settings do not change Windows adapter DNS.

## Adapter changes and tool mode

Read the adapter GUID from `nexus_status` before changing it. `nexus_adapter` with `action: "configure"` accepts a `changes` object:

```json
{"ipv4":{"dhcp":true}}
{"ipv4":{"address":"192.168.1.20","prefix":24,"gateway":"192.168.1.1"},"dns":["1.1.1.1","2606:4700:4700::1111"]}
{"dns":[]}
{"ipv6":{"observed":"2001:db8:1:2::1234","prefix":64,"suffix":"::5678"}}
```

The addresses above are examples, not recommended settings. Empty DNS restores automatic DNS. IPv6 may also provide `gateway` and `metric`. `temporaryAddresses` controls the existing **system-wide Windows temporary IPv6 policy**, even though a target adapter identifies the transaction.

IP/DNS changes use the same request plan, authenticated elevated helper, network revalidation and rollback watchdog as the UI. Driver edits require `deviceId` and `changes: [{key, expected: [...], values: [...]}]` from a fresh `action: "driver"` inventory, plus optional `restart`. They retain the existing GUID/index/PnP and current-value checks, read-only metadata restrictions, verification and rollback. The installed GUI already runs elevated, so the helper starts without a UAC prompt; driver writes run inside that helper, so an interrupted window still finishes or rolls back the transaction, and the window stops waiting after 90 s. A driver restart may disconnect the network. Once an adapter transaction begins it must finish or roll back; cancelling its job is rejected to avoid an ambiguous write outcome. Inspect `committed`, `applied`, `reverted` and elevation outcome fields in the returned result.

Mode changes operate on the actual window and reuse its transport/screens. Return to diagnosis and finish active work before changing adapters.

The load screen uses the existing local broadcast test, with 1024-byte packets, TTL one, a physical private on-link adapter and repeated source/link validation. Rates are LOW 256, MEDIUM 512, HIGH 1024 and MAX 2048 KiB/s. `nexus_load start` defaults to LOW. It runs until stopped, the view closes, or the source/link disappears. This bounded test is not a measurement of a gigabit link's maximum capacity.

## ChatGPT web

ChatGPT web cannot directly call a listener on this PC's loopback address. It needs a reachable authenticated HTTPS endpoint or an OpenAI Secure MCP Tunnel associated with the target account/workspace. No public tunnel or remote ChatGPT app is created by the Codex registration script.

For a private connection, configure the tunnel client to forward to `http://127.0.0.1:1032/mcp` and select that tunnel when creating the ChatGPT developer-mode app; the remote agent still calls `nexus_connect` and you accept in the Nexus window. This additionally requires a tunnel ID, a runtime credential and the account's tunnel/developer-mode permissions. Keep secrets out of prompts and repository files. See the official [Secure MCP Tunnel setup](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) and [ChatGPT connection instructions](https://developers.openai.com/plugins/deploy/connect-chatgpt).

## Verification

```powershell
gradle compileJava
gradle test --tests 'mx.nexus.diagnosis.mcp.*'
npm install --prefix build/mcp-client @modelcontextprotocol/sdk --no-audit --no-fund
node src/test/mcp/live.mjs
node src/test/mcp/codex.mjs (Get-Command codex).Source
node src/test/mcp/vpn.mjs '<adapter-guid>' '<observed-device-ip>'
```

The unit tests cover the session handshake, the consent flow (accept, deny twice, pending decision, token reuse by argument and header) and the transport rejections. The live SDK test needs a running Nexus instance and your Aceptar in its dialog. It checks discovery, the refusal before `nexus_connect`, structured results, real loopback ping/trace, several network evaluations, job cancellation, rejection of invalid settings, a temporary settings patch followed by restoration, driver inventory, load-mode navigation, window control and a second session reusing the token. It does not apply adapter writes or start broadcast load. The Codex test uses its real app-server to verify tool discovery without creating a task or invoking a model. Evidence is written under `build/reports/mcp/`.

The targeted VPN test drives the Streamable HTTP session by hand, asks for your approval, reads filtered views, identifies the explicitly supplied device, compares automatic and selected-adapter ICMP, and verifies separate physical/tunnel trace legs. It writes `build/reports/vpn-mcp/after.json`. Source/IP/MAC/name availability depends on the live VPN and services; a completed job is not proof that all protocols answered. No adapter settings, routes or metrics are changed.
