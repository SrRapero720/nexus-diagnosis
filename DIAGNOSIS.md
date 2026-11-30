# Nexus-Diagnosis — Catálogo de opciones de implementación

**Proyecto:** NeXus Diagnosis (marca de ReplicatedStudios)
**Plataforma:** Windows 10 1809+ / Windows 11
**Stack:** Java 25 + GraalVM `native-image` + bindings propios

---

## Índice

0. [Decisión previa: FFM sobre JNI/JNA](#0-decisión-previa-ffm-sobre-jnijna)
1. [Inventario y configuración del adaptador](#1-inventario-y-configuración-del-adaptador)
2. [ICMP, traceroute y MTU](#2-icmp-traceroute-y-mtu)
3. [DNS — resolución y configuración](#3-dns--resolución-y-configuración)
4. [Módulo: manipulación de DNS](#4-módulo-manipulación-de-dns)
5. [Módulo: interceptación TLS y proxy transparente](#5-módulo-interceptación-tls-y-proxy-transparente)
6. [Identidad externa: ASN, ISP, prefijo](#6-identidad-externa-asn-isp-prefijo)
7. [Ancho de banda y bufferbloat](#7-ancho-de-banda-y-bufferbloat)
8. [Módulo: ruptura IPv4 / IPv6](#8-módulo-ruptura-ipv4--ipv6)
9. [Hardware y driver de la NIC](#9-hardware-y-driver-de-la-nic)
10. [Servicios de Windows y quién acapara la tarjeta](#10-servicios-de-windows-y-quién-acapara-la-tarjeta)
11. [Observabilidad profunda](#11-observabilidad-profunda)
12. [WiFi](#12-wifi)
13. [Arquitectura y empaquetado](#13-arquitectura-y-empaquetado)
14. [Infraestructura de sondas propia](#14-infraestructura-de-sondas-propia)
15. [Apéndice: dependencias](#15-apéndice-dependencias)

---

## 0. Decisión previa: FFM sobre JNI/JNA

Condiciona todo lo demás, así que se decide antes que ninguna funcionalidad.

| Opción | Veredicto | Razón |
|---|---|---|
| **FFM (`java.lang.foreign`)** | **Primaria** | Finalizada en Java 25. Downcalls y upcalls soportados en `native-image` con `--enable-native-access`. Sin dependencias externas. |
| **JNI + shim C propio** | **Puntual** | Solo donde el modelo de la API sea hostil: sesiones ETW, parsing de estructuras variables, COM/WMI. Linkeable estáticamente con `-H:CLibraryPath`. |
| **JNA** | **Descartada** | Proxies dinámicos + reflexión → metadata de reachability enorme, hay que empaquetar `jnidispatch.dll`, coste por llamada alto. Contradice el binario único. |

**Restricciones de GraalVM a respetar desde el día uno:**

- Los `FunctionDescriptor` y `Linker.downcallHandle()` deben ser constantes alcanzables en build time. Si los construyes dinámicamente, `native-image` no los pliega y falla en runtime.
- `jextract` sobre headers del SDK de Windows genera resultados inservibles por las macros. Para ~40-60 funciones sale mejor escribir los descriptores a mano.
- Plan B si la fricción es excesiva: `jlink` con runtime recortado. Pierdes arranque instantáneo y `.exe` único, no el producto.

---

## 1. Inventario y configuración del adaptador

`iphlpapi.dll` + `netioapi.h`. Todo sin privilegios.

| Función | Qué aporta |
|---|---|
| `GetAdaptersAddresses` | IPs v4/v6, sufijo DNS, servidores DNS, `Dhcpv4Server`/`Dhcpv6Server`, flags DDNS/RA, MTU, tipo de interfaz |
| `GetIpForwardTable2` + `GetBestRoute2` | Tabla de rutas, gateway real, métricas |
| `GetIpNetTable2` | Vecinos ARP/NDP — verifica L2 al gateway antes de culpar a la WAN |
| `GetIfEntry2` | Contadores por interfaz: `InDiscards`, `InErrors`, `OutErrors`, velocidad negociada real |
| `GetTcpStatisticsEx` / `GetIcmpStatisticsEx` | Retransmisiones, resets, TTL exceeded — señal barata de congestión |
| `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`) | Qué PID tiene qué socket abierto |
| `NotifyIpInterfaceChange` / `NotifyRouteChange2` | Modo evento en vez de polling (upcalls FFM) |

**Anomalías de ruta a detectar:**
- Rutas huérfanas de VPN (`0.0.0.0/1` + `128.0.0.0/1`)
- Gateways por defecto duplicados
- Métricas en conflicto entre interfaces
- Interfaz VPN con DNS que no resuelve la LAN

**Registro** — `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: `DhcpServer`, `DhcpNameServer`, leases, configuración estática.

**DHCP secundario:** no lo expone ninguna API. O se lee del registro, o se emite un `DHCPINFORM` a broadcast por UDP/68 y se cuentan las respuestas. Esta segunda vía es además la única forma seria de detectar un DHCP rogue en la LAN.

---

## 2. ICMP, traceroute y MTU

- **`IcmpCreateFile` / `IcmpSendEcho2` / `Icmp6SendEcho2`** — ICMP real **sin privilegios de administrador**. Es lo que Java puro no da: `InetAddress.isReachable()` degrada a TCP/7 y miente.
- **Traceroute** — el mismo `IcmpSendEcho2` con `IP_OPTION_INFORMATION.Ttl` incremental.
- **Paris-traceroute** — fijar identificador y payload para mantener el mismo flow hash y evitar que ECMP desordene los saltos.
- **Modo MTR** — traceroute continuo con pérdida y jitter por salto.
  > Regla de interpretación: pérdida en un salto intermedio que **no** se propaga a los saltos posteriores es rate-limit de ICMP, no un fallo real.
- **PMTUD black hole** — `IcmpSendEcho2` con flag DF y búsqueda binaria del tamaño. Detecta el 1492 de PPPoE y los túneles mal clampeados. Síntoma indistinguible de "algunas páginas no cargan".
- **Traceroute TCP/UDP** a puertos concretos (443, 53) para filtrado selectivo. Requiere capturar el ICMP de retorno → raw socket (admin) o WinDivert.

---

## 3. DNS — resolución y configuración

Motor propio con **dnsjava** (Java puro), no `DnsQuery_W`. Da control de EDNS0, fallback TCP, timeouts y validación DNSSEC (`ValidatingResolver` con trust anchor de la raíz).

`DnsQueryEx` con `DNS_QUERY_BYPASS_CACHE` sirve para una cosa concreta: comparar qué contesta el stub resolver de Windows contra lo que contesta el servidor directamente. Discrepancia = caché envenenada o NRPT/DoH interceptando.

**Comprobaciones base:**
- Reverse DNS y coherencia PTR ↔ A
- Sufijos de búsqueda y orden de resolución multi-homed
- `hosts`
- NRPT — `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
- DoH per-adapter de Win11 — `Dnscache\InterfaceSpecificParameters`

DoH vía `java.net.http.HttpClient` (HTTP/2), sin dependencias.

---

## 4. Módulo: manipulación de DNS

> **Principio metodológico:** no puedes confiar en ningún resolver como referencia. Necesitas un oráculo independiente — resolución iterativa propia desde root hints, y un autoritativo tuyo que reporte lo que realmente le llegó. Todo lo demás es comparar opiniones.

### 4.1 Secuestro de NXDOMAIN (portal de búsqueda)

Consultar 3-5 etiquetas aleatorias de 32 caracteres en TLDs distintos (`.com`, `.net`, `.mx`). Deben devolver NXDOMAIN. Si devuelven A:

- Si la misma IP se repite en todas las consultas aleatorias → wildcard del resolver.
- ASN de esa IP: normalmente cae en el ASN del propio ISP, lo que lo confirma.
- TTL: los portales devuelven TTL 0 o absurdamente bajo.

### 4.2 Proxy transparente de DNS (redirección del 53)

De más débil a más fuerte:

1. **Consulta a una IP que no corre DNS.** Cualquier respuesta = interceptación. Débil: algunos ISPs solo redirigen resolvers conocidos.
2. **Sondas `whoami`** — `whoami.cloudflare` CH TXT contra 1.1.1.1, `o-o.myaddr.l.google.com` TXT contra 8.8.8.8. Devuelven la IP de egreso del resolver que realmente atendió. Si pertenece al ASN del ISP en vez de Cloudflare/Google, la consulta nunca salió.
3. **Autoritativo propio (definitiva)** — dominio y servidor propios, consulta `<nonce>.probe.nexus.tld`. El servidor registra IP origen, source port, TXID y capitalización, y lo devuelve en el TXT. Esta sonda cubre simultáneamente 4.2, 4.5 y 4.6.

### 4.3 Inyección de respuestas en tránsito

Un middlebox contesta antes que el resolver real. **No cerrar el socket tras la primera respuesta**: seguir leyendo del mismo `DatagramSocket` ~1s.

- Dos respuestas, mismo TXID, contenido distinto → inyección activa.
- Una sola respuesta pero incoherente → reescritura en el propio resolver.

Prueba forense limpia: comparar el TTL del paquete IP de la respuesta contra el de una respuesta legítima del mismo servidor. Requiere captura (PktMon / WinDivert).

### 4.4 DNSSEC roto o desactivado

- `sigok.verteiltesysteme.net` debe resolver.
- `sigfail.verteiltesysteme.net` y `dnssec-failed.org` **deben fallar**. Si `sigfail` resuelve, el resolver no valida.
- Consulta con bit DO: si no vienen RRSIG, un middlebox está tirando EDNS0.
- Distinguir tres estados: **no valida** / **valida** / **valida pero un intermedio strippea el flag AD**.

### 4.5 Salud del transporte

- Respuesta >512 bytes por UDP: pérdida consistente = middlebox que dropea fragmentos o respuestas grandes. Síntoma real: dominios con DNSSEC o muchos MX no resuelven.
- Fallback a TCP/53: muchos routers domésticos no lo soportan.
- Barrer tamaños de buffer EDNS0 (512 / 1232 / 4096) y determinar el máximo real.

### 4.6 Entropía y resistencia a envenenamiento

Medible directamente con el autoritativo propio:

- **Randomización 0x20** — enviar `WwWw.PrObE.nexus.tld`; el servidor reporta la capitalización recibida. Si llegó normalizada, el resolver no preserva 0x20.
- **Aleatoriedad de source port** — 20 consultas; puertos secuenciales o fijos = vulnerable a Kaminsky.
- **Entropía de TXID** — mismo mecanismo.

No es diagnóstico de fallo sino evaluación de calidad del ISP. Material comercial cuando arranque Nexus como proveedor.

### 4.7 Origen del secuestro — cadena de descarte

1. **Local** — `hosts`, NRPT, DoH per-adapter, sufijos de búsqueda, orden multi-homed, LSP en el catálogo Winsock.
2. **Router / DHCP** — comparar el DNS ofrecido por DHCP contra los resolvers declarados del ISP; un DNS en un ASN raro es DHCP rogue o router comprometido. Consulta directa al gateway vs consulta directa al resolver del ISP: si difieren, el router reescribe.
3. **ISP** — si local y router están limpios y persiste la divergencia contra la resolución iterativa desde root, es la red del proveedor.

### 4.8 Bloqueo de DNS cifrado

- Canario `use-application-dns.net`: NXDOMAIN = la red señaliza "desactiva DoH".
- Puerto 853 (DoT): ¿acepta conexión? ¿el certificado es el esperado?
- Endpoints DoH conocidos: ¿resuelven, conectan, y el certificado valida contra el bundle embebido? Si el DoH está MITM'd, se combinan los módulos 4 y 5.

### 4.9 Matriz de comparación (el motor)

Resolver un set de dominios de control contra:

- Resolver del sistema
- Gateway
- Resolvers declarados del ISP
- 1.1.1.1 / 8.8.8.8 / 9.9.9.9
- Los mismos por DoH
- **Resolución iterativa propia desde root hints**

Diff de conjuntos de respuestas. Para cada divergencia, verificar si la IP devuelta pertenece al ASN esperado del CDN. `google.com` apuntando al ASN del ISP es sospechoso — aunque puede ser un nodo de caché legítimo; el módulo 5 lo desambigua.

### 4.10 Notas de implementación

- **dnsjava** cubre casi todo, incluida validación DNSSEC.
- La doble respuesta de 4.3 requiere `DatagramSocket` crudo.
- La iterativa desde root exige empaquetar root hints + KSK y manejar el rollover: actualizables por red, con fallback al bundle embebido.

---

## 5. Módulo: interceptación TLS y proxy transparente

### 5.1 Doble validación — tienda de Windows vs bundle embebido

Prueba central. Empaquetar un root store propio (CCADB/Mozilla) en el binario. Para cada conexión de prueba, validar contra ambos:

| Bundle embebido | Tienda de Windows | Interpretación |
|---|---|---|
| ✔ | ✔ | Limpio |
| ✘ | ✔ | **Hay una raíz instalada localmente firmando el tráfico → interceptación** |
| ✘ | ✘ | Certificado inválido o red rota |

### 5.2 Identificar al culpable por el emisor

`crypt32.dll` vía FFM: `CertOpenSystemStore("ROOT")` + `CertEnumCertificatesInStore` sobre `LocalMachine\ROOT`, `CurrentUser\ROOT` y la tienda Enterprise. Diff contra el Microsoft Trusted Root Program.

Cada raíz extra es candidata, y el CN identifica el producto: `Kaspersky Anti-Virus Personal Root`, `ESET SSL Filter CA`, `Bitdefender Personal CA`, `Fortinet CA`, `Cisco Umbrella`, `DO_NOT_TRUST_FiddlerRoot`, `Avast trusted CA`. El reporte nombra el producto, no "certificado sospechoso".

### 5.3 Canario con pinning propio

Endpoint propio con SPKI pinneado en el binario. Cualquier mismatch ahí es interceptación garantizada — cero falsos positivos por rotación de certificados de CDN, que es el ruido que arruina esta detección cuando se hace contra dominios de terceros.

### 5.4 Heurísticas del certificado presentado

Cuando no se puede pinnear, el leaf de un proxy delata:

- **Ausencia de SCTs de Certificate Transparency** (OID `1.3.6.1.4.1.11129.2.4.2`). Todo certificado de CA pública emitido desde 2018 los lleva; su ausencia en un sitio grande es señal fortísima.
- Sin URLs de OCSP ni CRL, sin AIA.
- Validez corta y redonda — los proxies emiten al vuelo.
- Keys y algoritmos de firma homogéneos entre dominios que en realidad usan CAs distintas.
- Mismo emisor para dominios con CAs conocidas diferentes → un único firmante intermedio.

### 5.5 Fingerprint del ClientHello reflejado

Servidor propio que devuelve el JA3/JA4 del handshake recibido. Si difiere del enviado, un middlebox renegoció.

Pruebas activas de lo que rompe a los proxies:

- Valores **GREASE** y extensiones desconocidas — los middleboxes viejos las rechazan.
- **TLS 1.3 puro** — muchos degradan a 1.2.
- **ALPN `h2`** — los proxies suelen forzar HTTP/1.1.
- **ECH** — si falla solo en esta red, hay inspección de SNI.

> JSSE es demasiado rígido para construir ClientHellos arbitrarios. Usar **BouncyCastle TLS** (`org.bouncycastle.tls`), que da control total de extensiones, orden de cifrados y GREASE. Java puro, sin bindings.

### 5.6 Proxy HTTP transparente e inyección de contenido

Contra un endpoint propio por HTTP plano:

- ¿La petición llegó desde la IP pública del cliente o desde otra? Lo reporta el servidor.
- Headers inyectados: `Via`, `X-Forwarded-For`, `X-Cache`, `Proxy-Connection`, `Server` alterado.
- Recurso de hash conocido: cuerpo distinto = inyección (publicidad, avisos de consumo del ISP, portal cautivo).
- Portal cautivo: endpoint que devuelve 204; comprobar que devuelva 204 y no un 302.

### 5.7 Filtrado por SNI e inyección de RST

Contra una IP propia en 443, abrir conexiones variando el SNI. RST inmediato tras el ClientHello para un SNI concreto y no para otros = filtrado por SNI.

Para distinguir **RST inyectado** de reset legítimo: comparar el TTL del paquete RST contra el del tráfico legítimo del mismo host. TTL distinto = lo generó un equipo intermedio. Requiere captura (PktMon o WinDivert) — única parte de este módulo que no es Java puro.

### 5.8 Configuración de proxy del sistema

- WinHTTP — `WinHttpGetDefaultProxyConfiguration` y configuración por usuario.
- WinINET/IE — proxy per-user y excepciones.
- **WPAD** — por DHCP opción 252 y por DNS (`wpad.<sufijo>`). Que WPAD resuelva ya es hallazgo reportable: vector de ataque clásico.
- Descargar y analizar el PAC: a dónde manda qué, y si el host del PAC es alcanzable.
- Correlacionar con el módulo WFP (§10): filtros en 443 propiedad de proveedores de AV/VPN = inspección SSL a nivel de callout driver.

### 5.9 Coherencia de destino

Tras conectar: PTR + ASN de la IP del peer. Si `google.com` conecta a una IP del ASN del ISP puede ser un nodo de caché legítimo (GGC) **o** un proxy. Lo resuelve §5.1 — si el certificado valida contra el bundle embebido es caché legítima; si no, es proxy.

### 5.10 Clasificación, no alarma

Este módulo genera falsos positivos si se trata como binario. Tres categorías en el reporte:

| Categoría | Criterio | Severidad |
|---|---|---|
| **Interceptación corporativa/local** | Raíz en la tienda del equipo, emisor identificable como AV o appliance | Informativo — esperado en entorno de empresa |
| **Caché / CDN dentro del ISP** | Certificado válido contra bundle público, ASN local | Normal y deseable |
| **Interceptación no atribuible** | Certificado que no valida contra bundle público, raíz no identificable, o mismatch en el canario pinneado | **Hallazgo grave** |

---

## 6. Identidad externa: ASN, ISP, prefijo

- **Team Cymru vía DNS** — `origin.asn.cymru.com`, `peer.asn.cymru.com`. Barato, sin API key, y ya se habla DNS con dnsjava.
- **RDAP** — `rdap.arin.net`, `rdap.lacnic.net`: titular del prefijo y rango asignado.
- **MaxMind GeoLite2-ASN en `.mmdb` local** — importante para que el diagnóstico funcione con internet degradado. Hay lectores mmdb en Java puro.
- **Detección de CGNAT** — IP local en `100.64.0.0/10` (RFC 6598), o IP WAN del router ≠ IP pública vista desde fuera. Dos niveles de discrepancia = triple NAT. Diferenciador directo para soporte de ISP.

---

## 7. Ancho de banda y bufferbloat

| Opción | Notas |
|---|---|
| **Cliente iperf3 en Java puro** | El protocolo de control es JSON sobre TCP; implementable sin nativo. Permite medir contra servidores propios de ReplicatedStudios — mucho más útil para soporte que un speedtest genérico |
| **NDT7 (M-Lab)** | WebSocket, protocolo abierto y documentado, cliente Java viable |
| **`speed.cloudflare.com`** | HTTP multi-conexión, sin key, servidores en el IXP local |

**Bufferbloat / latencia bajo carga** — medir RTT durante saturación (metodología RPM de Apple o AIM de Cloudflare), calificación A-F. Es *la* métrica que explica "tengo 500 megas y el Zoom se corta", y casi ningún diagnosticador la reporta.

> Usar `Thread` plataforma para los flujos paralelos de medición, no virtual threads: el scheduler contamina las muestras de latencia.

> **Cierre ordenado de iperf3.** Al terminar la ventana medida el cliente deja de contar bytes pero sigue drenando los flujos de descarga, manda `TEST_END`, completa `EXCHANGE_RESULTS` → `DISPLAY_RESULTS` → `IPERF_DONE` y espera a que el servidor cierre el control antes de cerrar los sockets de datos. Cerrar con datos sin leer provoca un RST y el servidor aborta la prueba. Entre descarga y subida el servidor tarda en volver a escuchar: antes de `TEST_RUNNING`, un rechazo, reset, EOF o `ACCESS_DENIED` se reintenta con espera corta (hasta 3 s) sin gastar un reintento de la fase. La prueba solo corre a petición del usuario o de MCP.

---

## 8. Módulo: ruptura IPv4 / IPv6

Módulo dedicado — es el caso de uso estrella ("internet va en algunas páginas").

- Resolver A y AAAA por separado y **conectar ambas familias** midiendo cada una (Happy Eyeballs manual). Si AAAA responde pero la conexión v6 muere en el SYN, hay v6 anunciado sin salida real: el navegador tarda ~300 ms en caer a v4 y el usuario lo percibe como "lento o roto a ratos".
- Cadena de verificación por niveles, cada uno falla distinto:
    1. ¿Hay RA con prefijo global?
    2. ¿Hay ruta por defecto v6?
    3. ¿El gateway v6 responde NDP?
    4. ¿Hay salida al exterior?
- Restos de **Teredo, 6to4, ISATAP** activos.
- ULA-only anunciada.
- **NAT64 / DNS64** — query a `ipv4only.arpa`.
- Caso FiberHome ya documentado: prefijo delegado pero sin NDP proxy → los hosts detrás no salen.
- Comparar comportamiento por familia contra un set de destinos conocidos y reportar el salto exacto donde muere cada una.

---

## 9. Hardware y driver de la NIC

- **SetupAPI / CfgMgr32** — `SetupDiGetClassDevs(GUID_DEVCLASS_NET)`: versión y fecha de driver, proveedor, INF. `CM_Get_DevNode_Status` para el código de problema (`CM_PROB_*`: error 43, driver no cargado, recurso en conflicto).
- **Propiedades avanzadas del adaptador** — `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\000X`.

  Aquí vive el 80% de los fallos reales de "internet lento" en Ethernet:
    - Energy Efficient Ethernet / Green Ethernet
    - Speed & Duplex forzado a 100/Half
    - Flow Control
    - Interrupt Moderation
    - Large Send Offload v2
    - RSS deshabilitado
    - Jumbo frames mal configurado

  Un módulo que detecte **y corrija** esto justifica el producto por sí solo.

- **PDH (`pdh.dll`)** — contadores `Network Interface(*)\Packets Received Errors`, `Output Queue Length`, `TCPv4\Segments Retransmitted/sec`. Binding FFM trivial, da series temporales.
- **`DeviceIoControl` + `IOCTL_NDIS_QUERY_GLOBAL_STATS`** para OIDs directos (legacy pero funciona). Alternativa moderna: `GetIfEntry2` + `MSNdis_*` en `root\WMI`.
- **WMI por COM nativo** (`nativebridge/Com` + `nativebridge/Wmi`): un hilo STA propio, llamadas por vtable con FFM y consultas con plazo (`IWbemServices::ExecQuery` + `IEnumWbemClassObject::Next`). Sustituye a los scripts PowerShell (sin ExecutionPolicy, AppLocker ni ~500 ms de arranque por proceso). Task Scheduler, `IShellLinkW` y `HNetCfg` usan el mismo runtime COM.

---

## 10. Servicios de Windows y quién acapara la tarjeta

- **WFP (`fwpuclnt.dll`)** — `FwpmEngineOpen0` + `FwpmFilterEnum0` para listar filtros activos; `FwpmNetEventEnum5` para eventos de drop **con el filter ID culpable**. Responde literalmente "qué programa está bloqueando el tráfico": antivirus, VPN, firewall de terceros. Es la funcionalidad más valiosa del catálogo y casi nadie la implementa. Requiere admin.
- **Catálogo Winsock** — `WSCEnumProtocols` + `WSCEnumNameSpaceProviders` para detectar **LSPs de terceros** corruptos (malware, VPNs viejas, proxies). Fix: `netsh winsock reset`.
- **SCM** — `OpenSCManager` / `EnumServicesStatusEx` sobre `Dhcp`, `Dnscache`, `NlaSvc`, `WlanSvc`, `nsi`, `netprofm`, `iphlpsvc`, `WinHttpAutoProxySvc`, `RemoteAccess`. Un `Dnscache` detenido produce síntomas idénticos a "DNS del ISP caído".
- **Proxy y PAC** — ver §5.8.
- **Interceptación TLS** — ver §5 completo.

---

## 11. Observabilidad profunda

Ordenados de menos a más fricción de licencia. **Elegir uno.**

| Opción | Privilegios | Licencia | Notas |
|---|---|---|---|
| **ETW** | Admin | Libre | Proveedores `Microsoft-Windows-TCPIP`, `-NDIS`, `-DNS-Client`, `-WLAN-AutoConfig`. Consumo con `StartTrace`/`ProcessTrace` + `tdh.dll`. Da retransmisiones, RSTs, resets de NDIS, motivos de desconexión WiFi. Opción correcta, pero es el binding más costoso — candidata clara al shim C |
| **PktMon** | Admin | Incluido en Windows | Viene en Win10 1809+. Captura, exporta pcapng, y dice **en qué componente del stack se descarta un paquete**. Cero instalación. Shell-out estructurado |
| **WinDivert** | Admin | **Dual GPLv3 / comercial** | Captura e inyección en modo usuario sobre WFP. Potente para traceroute TCP/UDP y análisis L3/L4. Producto cerrado ⇒ implica compra |
| **Npcap** | Admin | **Npcap OEM de pago** | El más capaz, pero la redistribución comercial exige licencia. Descartar salvo que ya se vaya a pagar |

---

## 12. WiFi

Todo `wlanapi.dll`. Hay más profundidad de la que parece.

- `WlanOpenHandle`, `WlanEnumInterfaces`, `WlanScan` + notificación de scan completo.
- `WlanQueryInterface(wlan_intf_opcode_current_connection)` → `WLAN_ASSOCIATION_ATTRIBUTES`: RSSI, calidad de señal, tasas rx/tx reales, phy type actual, BSSID asociado.
- **`WlanGetNetworkBssList`** — la mina de oro: devuelve el **blob crudo de Information Elements del beacon** por BSSID. Parseándolo se obtiene:
    - Ancho de canal
    - HT / VHT / HE / EHT → WiFi 4/5/6/7 **real**, no lo que dice la etiqueta
    - Streams espaciales
    - Código de país, canales DFS
    - WPA3 / PMF
    - **BSS Load IE** → número de estaciones asociadas y **utilización de aire del canal**. Esa es la métrica real de congestión WiFi, no "cuántas redes veo"
- `WlanGetInterfaceCapability` — bandas y phy soportados por la tarjeta. Para el detalle fino de canales soportados, `netsh wlan show drivers` sigue siendo la fuente práctica.
- `WlanRegisterNotification` + `WlanReasonCodeToString` — roaming, desasociaciones y **código de motivo** de cada desconexión. El historial de roaming es el diagnóstico de "se me cae el WiFi".
- **Pérdida de paquetes WiFi** — `GetIfEntry2` `InDiscards`/`InErrors` correlacionado con RSSI y utilización del canal en ventana temporal.

> **Gotcha crítico:** desde Windows 10 1803, `WlanGetNetworkBssList` exige **servicios de ubicación activos** para procesos no elevados. Si no, devuelve lista vacía sin error claro. Hay que detectarlo y guiar al usuario, o elevar. Además Windows limita la frecuencia de scan (~4 s mínimo, más si hay tráfico).

---

## 13. Arquitectura y empaquetado

**Separación de privilegios.** La ventana instalada siempre corre elevada (tarea programada sin UAC), así que WFP, ETW, DHCP y la auditoría de puente se ejecutan dentro del proceso. El helper elevado, comunicado por named pipe autenticado, queda solo para las escrituras transaccionales (configuración IP/DNS y ajustes avanzados del driver): aísla la transacción en otro proceso para que termine o se revierta aunque la ventana se cierre. Esas escrituras usan las clases CIM de NetTCPIP (`MSFT_NetIPAddress`, `MSFT_NetRoute`, `MSFT_NetIPInterface`, `MSFT_NetIPv6Protocol`) por COM, igual que `New-NetIPAddress` o `Set-NetIPInterface`, y `SetInterfaceDnsSettings` para el DNS fijo; no se lanza `netsh`.

**`native-image`.** `--enable-native-access=ALL-UNNAMED`. Vigilar que ningún `FunctionDescriptor` se construya en runtime.

**Firma Authenticode obligatoria.** Un binario que toca WFP y ETW sin firmar EV va a ser marcado por SmartScreen y por cualquier EDR corporativo.

**Salida.** JSON estructurado como formato canónico + render a PDF/HTML. Si el JSON es el artefacto primario, el mismo motor sirve luego como herramienta de soporte remoto del ISP: el cliente manda el reporte y el NOC lo lee.

> **Orden de trabajo recomendado:** definir el modelo de datos del reporte (el JSON canónico) **antes** que ningún binding. Eso determina qué APIs se necesitan de verdad y cuáles son adorno.

---

## 14. Infraestructura de sondas propia

Dependencia compartida por varios módulos. Conviene decidirla temprano.

**Qué hace falta:** una VM pequeña, un dominio, y tres servicios:

1. **Autoritativo DNS** que registre y devuelva IP origen, source port, TXID y capitalización de cada consulta.
2. **Endpoint TLS** con certificado pinneado y reflexión de JA3/JA4 del ClientHello recibido.
3. **Endpoint HTTP** que eche de vuelta la IP de origen, los headers recibidos, y sirva recursos de hash conocido.

**Qué habilita:**

| Sonda | Sin infraestructura | Con infraestructura |
|---|---|---|
| §4.2 Proxy transparente DNS | Heurística | Determinista |
| §4.6 Entropía del resolver | Imposible | Medible |
| §5.3 Canario pinneado | Imposible | Determinista |
| §5.5 Fingerprint ClientHello | Imposible | Determinista |
| §5.6 Proxy HTTP e inyección | Heurística | Determinista |
| §7 Bandwidth | Servidores de terceros | Medición contra la propia red |

---

## 15. Apéndice: dependencias

### DLLs de Windows a bindear

| DLL | Uso |
|---|---|
| `iphlpapi.dll` | Adaptadores, rutas, ARP/NDP, estadísticas, ICMP |
| `wlanapi.dll` | Todo el módulo WiFi |
| `crypt32.dll` | Enumeración de raíces de la tienda de certificados |
| `fwpuclnt.dll` | Filtros WFP y eventos de drop |
| `ws2_32.dll` | Catálogo Winsock y LSPs |
| `advapi32.dll` | SCM (servicios), sesiones ETW |
| `tdh.dll` | Decodificación de eventos ETW |
| `setupapi.dll` / `cfgmgr32.dll` | Enumeración de dispositivos y estado del driver |
| `pdh.dll` | Contadores de rendimiento |
| `winhttp.dll` | Configuración de proxy del sistema |
| `dnsapi.dll` | Solo para contrastar el stub resolver de Windows |

### Librerías Java

| Librería | Uso |
|---|---|
| **dnsjava** | Motor DNS completo, incluida validación DNSSEC |
| **BouncyCastle TLS** (`org.bouncycastle.tls`) | ClientHello arbitrarios, GREASE, control de extensiones |
| **BouncyCastle PKIX** | Parsing de extensiones de certificado, SCTs de CT |
| Lector **mmdb** | GeoLite2-ASN offline |
| `java.net.http` (JDK) | DoH, HTTP/2, bandwidth |
| `java.lang.foreign` (JDK) | Todos los bindings nativos |

### Recursos a empaquetar

- Root hints DNS + trust anchor KSK de la raíz (actualizables por red, con fallback embebido)
- Root store público (CCADB/Mozilla) para la doble validación de §5.1
- SPKI pinneado del endpoint canario propio
- Base GeoLite2-ASN
- Lista del Microsoft Trusted Root Program para el diff de §5.2