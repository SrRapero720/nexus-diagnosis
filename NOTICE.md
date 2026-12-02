# NOTICE

NeXus Diagnosis, network diagnostics for Windows.
Copyright (c) ReplicatedStudios (Mexico). NeXus is a trademark of ReplicatedStudios.

This product bundles third-party data and queries third-party network services. Everything listed here is
attributed below with what it is used for and how often it is contacted. NeXus Diagnosis identifies itself on
every outbound HTTP request with the `User-Agent` defined in
`src/main/java/mx/nexus/diagnosis/component/Http.java` (`NexusDiagnosis (ReplicatedStudios network diagnostics)`).

## Bundled data

### IEEE OUI / MA-L registry (`src/main/resources/oui.tsv.gz`)
Vendor lookup for MAC addresses on the local network (`data/Oui.java`). Derived from the public OUI/MA-L
registry published by the IEEE Registration Authority. The IEEE publishes the registry for public use and the
listing is the property of the IEEE. This file is a reformatted extract (OUI prefix -> organization name),
compressed. No IEEE assignment data is modified. Source: <https://standards-oui.ieee.org/>.

Bundling it offline is deliberate: it replaced a rate-limited third-party vendor API, so NeXus Diagnosis makes
**zero** network requests for vendor lookups.

### Font Awesome Free 5.15.3 (`src/main/resources/fonts/`)
The Solid and Brands fonts provide application and Bluetooth icons. Copyright (c) 2017 Fonticons, Inc. Source:
<https://github.com/FortAwesome/Font-Awesome/tree/5.15.3>. The desktop font is licensed under the SIL Open Font
License 1.1: <https://scripts.sil.org/OFL>. The complete license notice is bundled at
`src/main/resources/fonts/LICENSE-fontawesome.txt`. Font Awesome licensing details and attribution:
<https://fontawesome.com/license/free>.

## Network services queried

| Service | Used for | Cadence |
|---|---|---|
| **DataPacket** public iperf3 servers (`121.127.43.65` Querétaro, `89.187.164.1` Dallas, port 5201) | Bandwidth measurement (`component/Iperf3.java`) | Only when the user presses the button or an authorized MCP agent asks for it. Transfers several GB per run. |
| **Team Cymru** IP-to-ASN mapping DNS zones (`origin.asn.cymru.com`, `origin6.asn.cymru.com`, `AS<n>.asn.cymru.com`) | ASN and operator name for public IPs (`component/Cymru.java`) | A few queries per public IP resolved |
| **rdap.org** and the RIRs it redirects to (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC) | ISP / network registration lookup (`component/Rdap.java`) | One query per public IP |
| **ipify** (`api.ipify.org`, `api6.ipify.org`) | Public IP discovery, HTTP fallback only (`component/IdentityProbe.java`) | Only when the DNS methods below fail |
| **OpenDNS** resolvers (`208.67.222.222`, `myip.opendns.com`) | Public IP discovery, primary method (`component/IdentityProbe.java`) | Once per identity probe (60 s by default) |
| **Kinetic Panel** host `usc-tx-p25-a10-s.kineticpanel.net` | Default ICMP ping target, user-editable (`config/NexusConfig.java`) | One ICMP echo per second (1 s by default) while the ping test runs |
| **Google**, **Cloudflare** and **Wikipedia** web hosts (`google.com`, `cloudflare.com`, `wikipedia.org`) | IPv4/IPv6 reachability, Happy Eyeballs races and TLS inspection (`component/DualStack.java`, `component/Eyeballs.java`, `component/TlsInspect.java`) | Every dual-stack check (5 s by default) and every TLS inspection round |
| **Cloudflare** (`1.1.1.1`, `whoami.cloudflare` CHAOS) | Public IP cross-check, DNS health, traceroute/PMTU/bufferbloat anchor | Per probe cycle |
| **Google Public DNS** (`8.8.8.8`), **Quad9** (`9.9.9.9`) | Default DNS health resolvers (`config/NexusConfig.java`, user-editable) | Once per DNS check (15 s by default) |
| **Verisign** `dnssec-failed.org` | Deliberately broken DNSSEC test domain, used to check whether a resolver enforces validation (`component/DnsGuard.java`) | Once per DNS security round (300 s by default) |
| **DoH / DoT endpoints** of the configured resolvers | Encrypted DNS capability probe (`component/DnsGuard.java`) | Once per DNS security round (300 s by default) |
| Public **STUN** servers (Cloudflare, Google, Twilio, Nextcloud, sipgate, BlackBerry, FreeSWITCH, Sonetel, Antisip, Linphone, SIPTRUNK, Voys, IONOS, ULS, Solcon) | Public mapping and WAN path validation (`component/WanValidator.java`) | Every WAN validation round (60 s by default) |
| RFC 5780 **STUN** servers (`stun.voipgate.com`, `stun.sip.us`, `stun.t-online.de`, `stun.12connect.com`, `stun.voipbuster.com`, `stun.poivy.com`, `stun.nexphone.ch`) | NAT mapping and filtering behaviour (`component/NatBehavior.java`) | Every NAT round (600 s by default) |
| Public **SIP** servers (`sip.linphone.org`, `sip.callcentric.com`, `sip.telnyx.com`, `sip.sipnet.ru`, `sip.vonage.com` and the others in `data/Endpoint.java`) | One SIP OPTIONS request each to detect a SIP ALG rewriting headers (`component/SipAlg.java`) | Every NAT round (600 s by default) |

All of the above are **read-only probes**. NeXus Diagnosis never writes to, registers with, or mutates state on
any third-party service. UPnP, TR-064, printer and router probes only talk to devices on the local network and
only use read actions. The Windows Filtering Platform and ETW surfaces used by the elevated helper are
likewise enumerate-and-close only. No filter is ever created, modified or deleted.

Service names and trademarks belong to their respective owners. Their appearance here denotes the service
being queried, not affiliation with or endorsement of this product.

## Runtime dependencies

| Component | Licence |
|---|---|
| OpenJFX (JavaFX) | GPLv2 with Classpath Exception |
| Apache Log4j 2 | Apache License 2.0 |
| dnsjava | BSD 3-Clause |
| GraalVM SDK (`compileOnly`, build only) | UPL 1.0 / GPLv2+CPE |
