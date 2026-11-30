# NOTICE

NeXus Diagnosis, network diagnostics for Windows.
Copyright (c) ReplicatedStudios (Mexico). NeXus is a trademark of ReplicatedStudios.

This product bundles third-party data and queries third-party network services. Everything listed here is
attributed below with what it is used for and how often it is contacted. NeXus Diagnosis identifies itself on
every outbound HTTP request with the `User-Agent` defined in
`src/main/java/mx/nexus/diagnosis/component/Http.java` (`NexusDiagnosis (ReplicatedStudios network diagnostics)`).

## Bundled data

### IEEE OUI / MA-L registry — `src/main/resources/oui.tsv.gz`
Vendor lookup for MAC addresses on the local network (`net/Oui.java`). Derived from the public OUI/MA-L
registry published by the IEEE Registration Authority. The IEEE publishes the registry for public use; the
listing is the property of the IEEE. This file is a reformatted extract (OUI prefix -> organization name),
compressed; no IEEE assignment data is modified. Source: <https://standards-oui.ieee.org/>.

Bundling it offline is deliberate: it replaced a rate-limited third-party vendor API, so Nexus Diagnosis makes
**zero** network requests for vendor lookups.

### Font Awesome Free 5.15.3 — `src/main/resources/fonts/`
The Solid and Brands fonts provide application and Bluetooth icons. Copyright (c) 2017 Fonticons, Inc. Source:
<https://github.com/FortAwesome/Font-Awesome/tree/5.15.3>. The desktop font is licensed under the SIL Open Font
License 1.1: <https://scripts.sil.org/OFL>. The complete license notice is bundled at
`src/main/resources/fonts/LICENSE-fontawesome.txt`. Font Awesome licensing details and attribution:
<https://fontawesome.com/license/free>.

## Network services queried

| Service | Used for | Cadence |
|---|---|---|
| **DataPacket** public iperf3 servers (`121.127.43.65` Querétaro, `89.187.164.1` Dallas, port 5201) | Bandwidth measurement (`net/Iperf3.java`) | Explicit user consent only; never automatic without it, and at most once per 6 h automatically. Transfers several GB per run. |
| **Team Cymru** IP-to-ASN mapping DNS zones (`origin.asn.cymru.com`, `origin6.asn.cymru.com`, `AS<n>.asn.cymru.com`) | ASN and operator name for public IPs (`net/Cymru.java`) | A few queries per public IP resolved |
| **rdap.org** and the RIRs it redirects to (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC) | ISP / network registration lookup (`net/Rdap.java`) | One query per public IP |
| **ipify** (`api.ipify.org`, `api6.ipify.org`) | Public IP discovery, HTTP fallback only (`net/IdentityProbe.java`) | Only when the DNS methods below fail |
| **OpenDNS** resolvers (`208.67.222.222`, `myip.opendns.com`) | Public IP discovery, primary method (`net/IdentityProbe.java`) | Once per identity probe |
| **Cloudflare** (`1.1.1.1`, `whoami.cloudflare` CHAOS) | Public IP cross-check, DNS health, traceroute/PMTU/bufferbloat anchor | Per probe cycle |
| **Google Public DNS** (`8.8.8.8`), **Quad9** (`9.9.9.9`) | Default DNS health resolvers (`config/Settings.java`, user-editable) | Once per DNS cycle (60 s) |
| **Verisign** `dnssec-failed.org` | Deliberately-broken DNSSEC test domain, used to check whether a resolver enforces validation (`net/DnsGuard.java`) | Every 5th DNS cycle |
| **DoH / DoT endpoints** of the configured resolvers | Encrypted-DNS capability probe (`net/DnsGuard.java`) | Every 5th DNS cycle |

All of the above are **read-only probes**. Nexus Diagnosis never writes to, registers with, or mutates state on
any third-party service. The Windows Filtering Platform and ETW surfaces used by the elevated helper are
likewise enumerate-and-close only; no filter is ever created, modified or deleted.

Service names and trademarks belong to their respective owners. Their appearance here denotes the service
being queried, not affiliation with or endorsement of this product.

## Runtime dependencies

| Component | Licence |
|---|---|
| OpenJFX (JavaFX) | GPLv2 with Classpath Exception |
| Apache Log4j 2 | Apache License 2.0 |
| dnsjava | BSD 3-Clause |
| GraalVM SDK (`compileOnly`, build only) | UPL 1.0 / GPLv2+CPE |
