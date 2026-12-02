package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.DnsAggregate;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.support.Threads;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

/**
 * Resolvers sobre dnsjava: consulta el tipo pedido por UDP (reintento TCP si llega truncada), mide el RTT y clasifica NOERROR, NXDOMAIN, SERVFAIL, REFUSED y TIMEOUT.
 * También resuelve nombres por los DNS de la interfaz de pruebas.
 */
public final class DnsCheck {
    // EL DNS DEL SISTEMA (getaddrinfo) NO TIENE PLAZO NI OBEDECE LA INTERRUPCION: TODA CONSULTA QUE PUEDE BLOQUEAR CORRE EN
    // ESTA VISTA ACOTADA DEL ABANICO Y QUIEN PREGUNTA SOLO ESPERA SU PLAZO; UN DNS COLGADO RETIENE COMO MUCHO 16 HILOS
    private static final ExecutorService LOOKUPS = Threads.fanout(16);

    private DnsCheck() {}
    private record Query(int interfaceIndex, Ip source, Ip resolver, String name, int type, boolean dnssec, int timeoutMs, int attempt) {}

    /** Desenlace de una consulta: respuesta con cualquier rcode, timeout o error de red. */
    public enum Status {OK, NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT, ERROR}

    /** Resultado de una consulta con estado, RTT en ms, bandera AD, presencia de RRSIG y respuestas en texto. Para A y AAAA la respuesta es la propia IP. */
    public record Result(Status status, double ms, boolean ad, boolean rrsig, List<String> answers) {
        /** Indica si hubo respuesta del servidor. */
        public boolean ok() {
            return status != Status.TIMEOUT && status != Status.ERROR;
        }
    }

    /**
     * Construye un resolver dnsjava contra la IP dada en el puerto 53 con el timeout indicado.
     * Nunca consulta la configuración de resolvers del sistema.
     */
    public static SimpleResolver resolver(Ip ip, int timeoutMs) {
        SimpleResolver res = new SimpleResolver(new InetSocketAddress(ip.inet(), 53));
        res.setTimeout(Duration.ofMillis(Math.max(1, timeoutMs)));
        return res;
    }

    /**
     * Envía una consulta y devuelve el resultado clasificado, dnsjava reintenta por TCP si el bit TC viene activo.
     * Con {@code doBit} adjunta OPT/EDNS0 con DO para pedir validación DNSSEC.
     */
    public static Result ask(Resolver res, String name, int type, boolean doBit) {
        try {
            Name n = Name.fromString(name, Name.root);
            Message query = Message.newQuery(Record.newRecord(n, type, DClass.IN));
            // OPT/EDNS0 CON DO: PIDE AL RESOLVER QUE VALIDE Y DEVUELVA RRSIG/AD
            if (doBit) query.addRecord(new OPTRecord(4096, 0, 0, ExtendedFlags.DO), Section.ADDITIONAL);

            long t0 = System.nanoTime();
            Message resp = res.send(query);
            double ms = (System.nanoTime() - t0) / 1_000_000.0;

            boolean ad = resp.getHeader().getFlag(Flags.AD);
            List<String> answers = new ArrayList<>();
            boolean rrsig = false;
            for (Record r: resp.getSection(Section.ANSWER)) {
                if (r.getType() == Type.RRSIG) {
                    rrsig = true;
                    continue;
                }
                answers.add(r.rdataToString());
            }
            Status st = switch (resp.getRcode()) {
                case Rcode.NOERROR -> Status.OK;
                case Rcode.NXDOMAIN -> Status.NXDOMAIN;
                case Rcode.SERVFAIL -> Status.SERVFAIL;
                case Rcode.REFUSED -> Status.REFUSED;
                default -> Status.ERROR;
            };
            return new Result(st, ms, ad, rrsig, answers);
        } catch (IOException | IllegalArgumentException e) {
            // SocketTimeoutException/InterruptedIOException = SIN RESPUESTA A TIEMPO; EL RESTO = ERROR DE RED O NOMBRE
            boolean timeout = e instanceof SocketTimeoutException || e instanceof InterruptedIOException || e.getCause() instanceof TimeoutException;
            return new Result(timeout ? Status.TIMEOUT : Status.ERROR, -1, false, false, List.of());
        }
    }

    /** Consulta un tipo de registro contra un resolver (por IP) midiendo el RTT, un tipo desconocido da error. */
    public static Result query(Ip resolver, String name, String type, int timeoutMs) {
        return query(resolver, name, type, timeoutMs, false, 0);
    }

    /** Consulta un tipo de registro desde la interfaz y el origen dados. */
    public static Result query(int interfaceIndex, Ip source, Ip resolver, String name, String type, int timeoutMs) {
        return query(interfaceIndex, source, resolver, name, type, timeoutMs, false, 0);
    }

    /** Igual que {@link #query} pero con bit DO (DNSSEC), para medir la latencia y leer AD y RRSIG. */
    public static Result queryDnssec(Ip resolver, String name, String type, int timeoutMs) {
        return query(resolver, name, type, timeoutMs, true, 0);
    }

    private static Result query(Ip resolver, String name, String type, int timeoutMs, boolean dnssec, int attempt) {
        if (resolver != null && !Diagnostics.selectedGuid().isBlank()) {
            try {
                Diagnostics.Source source = Diagnostics.requireRoute(resolver.inet());
                return query(source.interfaceIndex(), Ip.of(source.address()), resolver, name, type, timeoutMs, dnssec, attempt);
            } catch (IllegalArgumentException unavailable) { return new Result(Status.ERROR, -1, false, false, List.of()); }
        }
        return query(-1, null, resolver, name, type, timeoutMs, dnssec, attempt);
    }

    private static Result query(int interfaceIndex, Ip sourceIp, Ip resolverIp, String name, String type, int timeoutMs, boolean dnssec,
                                int attempt) {
        if (resolverIp == null || name == null || name.isBlank() || type == null || timeoutMs < 1)
            return new Result(Status.ERROR, -1, false, false, List.of());
        try {
            int recordType = xtype(type);
            return Diagnostics.measure(new Query(interfaceIndex, sourceIp, resolverIp, name.toLowerCase(Locale.ROOT), recordType, dnssec, timeoutMs, attempt), Duration.ofMillis(500), () -> {
                try {
                    SimpleResolver resolver = resolver(resolverIp, timeoutMs);
                    if (sourceIp != null) {
                        // EL ORIGEN Y EL RESOLVER DEBEN SER DE LA MISMA FAMILIA Y LA RUTA DEBE SALIR POR ESA INTERFAZ
                        if (sourceIp.v6() != resolverIp.v6()) return new Result(Status.ERROR, -1, false, false, List.of());
                        InetAddress source = sourceIp.zoned(interfaceIndex).inet();
                        Diagnostics.requireRoute(interfaceIndex, source, resolver.getAddress().getAddress());
                        resolver.setLocalAddress(source);
                    }
                    return ask(resolver, name, recordType, dnssec);
                } catch (IllegalArgumentException e) { return new Result(Status.ERROR, -1, false, false, List.of()); }
            });
        } catch (IllegalArgumentException invalid) { return new Result(Status.ERROR, -1, false, false, List.of()); }
    }

    /**
     * Comprueba varios tipos de registro contra un hostname por el resolver dado, suma los ms de los que responden y cuenta OK sobre el total.
     * Además lanza una consulta con bit DO (primer tipo) para la latencia DNSSEC.
     */
    public static DnsAggregate check(Ip resolver, String name, List<String> types, int timeoutMs) {
        return check(-1, null, resolver, name, types, timeoutMs);
    }

    /** Comprueba varios tipos de registro desde la interfaz y el origen dados. */
    public static DnsAggregate check(int interfaceIndex, Ip source, Ip resolver, String name, List<String> types, int timeoutMs) {
        int ok = 0;
        double sumMs = 0;
        Result dnssec = null;
        // UNA VUELTA POR TIPO Y LA ULTIMA CON BIT DO (DNSSEC) SOBRE EL PRIMER TIPO CONFIGURADO (A SI NO HAY NINGUNO)
        for (int i = 0; i <= types.size(); i++) {
            boolean signed = i == types.size();
            String type = !signed ? types.get(i) : types.isEmpty() ? "A" : types.getFirst();
            // UN DATAGRAMA PERDIDO NO ES UN FALLO: EL TIMEOUT SE REPITE UNA VEZ CON SU PROPIA CLAVE, PORQUE LA CACHE DE
            // 500 ms DEVOLVERIA EL MISMO TIMEOUT A LA CONSULTA IDENTICA
            Result r = null;
            for (int attempt = 0; attempt < 2 && (r == null || r.status() == Status.TIMEOUT); attempt++)
                r = interfaceIndex > 0 ? query(interfaceIndex, source, resolver, name, type, timeoutMs, signed, attempt)
                        : query(resolver, name, type, timeoutMs, signed, attempt);
            if (signed) dnssec = r;
            else if (r.ok()) {
                ok++;
                sumMs += r.ms();
            }
        }
        return new DnsAggregate(ok, types.size(), sumMs, dnssec.ok() ? dnssec.ms() : -1, dnssec.ad(),
                dnssec.status() == Status.SERVFAIL);
    }

    /** Devuelve el código numérico del tipo de registro, un tipo desconocido no se transforma en una consulta distinta de la solicitada. */
    public static int xtype(String type) {
        int t = type == null ? -1 : Type.value(type.toUpperCase(Locale.ROOT));
        if (t < 0) throw new IllegalArgumentException("Unknown DNS record type: " + type);
        return t;
    }

    /**
     * Resuelve {@code host} esperando como mucho {@code timeoutMs}: a la familia pedida ({@code ipv6} nulo elige la de la
     * interfaz de pruebas) y por la interfaz dada ({@code interfaceIndex} ≤ 0 usa la de pruebas o la del sistema).
     *
     * @throws SocketTimeoutException si vence el plazo; UnknownHostException si el nombre no existe
     */
    public static InetAddress resolve(String host, Boolean ipv6, int interfaceIndex, long timeoutMs) throws IOException {
        // UN LITERAL NUNCA CONSULTA EL DNS: SE RESUELVE SIN SALTAR DE HILO
        if (Ip.parse(host) != null) return ipv6 == null ? resolve(host) : resolve(host, ipv6, interfaceIndex);
        return await(lookup(() -> ipv6 == null ? resolve(host) : resolve(host, ipv6, interfaceIndex)), timeoutMs);
    }

    /** Encola una consulta DNS que puede bloquear sin plazo; quien la pide la espera con {@link #await}. */
    public static <T> Future<T> lookup(Callable<T> query) {
        return LOOKUPS.submit(query);
    }

    /**
     * Espera una consulta de {@link #lookup} hasta {@code timeoutMs} y siempre la cancela al salir.
     *
     * @throws SocketTimeoutException si vence el plazo; InterruptedIOException si se interrumpe al llamador
     */
    public static <T> T await(Future<T> pending, long timeoutMs) throws IOException {
        try {
            return pending.get(Math.max(1, timeoutMs), TimeUnit.MILLISECONDS);
        } catch (TimeoutException late) {
            throw new SocketTimeoutException("DNS lookup timed out");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("DNS lookup interrupted");
        } catch (CancellationException cancelled) {
            throw new InterruptedIOException("DNS lookup cancelled");
        } catch (ExecutionException failure) {
            if (failure.getCause() instanceof IOException io) throw io;
            throw new IOException("DNS lookup failed", failure.getCause());
        } finally {
            pending.cancel(true);
        }
    }

    // RESUELVE UN DESTINO ELIGIENDO LA FAMILIA: CON UNA INTERFAZ SELECCIONADA QUE TIENE IPV4 UTILIZABLE INTENTA A
    // PRIMERO Y CAE A AAAA; SIN SELECCION USA EL RESOLVER DEL SISTEMA. UN LITERAL NUNCA SE CONSULTA POR DNS.
    static InetAddress resolve(String host) throws UnknownHostException {
        Ip literal = Ip.parse(host);
        if (literal != null) return literal.inet();
        if (Diagnostics.selectedGuid().isBlank()) return InetAddress.getByName(host);
        Adapter selected = Diagnostics.selected(AdapterFacts.capture());
        boolean hasV4 = selected.unicastV4().stream().anyMatch(ip -> !ip.duplicate() && !ip.tentative());
        if (hasV4) {
            try { return resolve(host, false); }
            catch (UnknownHostException noIpv4) {
                if (selected.unicastV6().isEmpty()) throw noIpv4;
            }
        }
        return resolve(host, true);
    }

    static InetAddress resolve(String host, boolean ipv6) throws UnknownHostException {
        return resolve(host, ipv6, -1);
    }

    // RESUELVE A LA FAMILIA PEDIDA: UN LITERAL IPV6 SE RESPETA Y UN LITERAL IPV4 PEDIDO EN IPV6 SE EXPRESA MAPEADO
    // (::ffff:a.b.c.d). UN NOMBRE SE PREGUNTA A LOS DNS DE LA INTERFAZ ELEGIDA, SALIENDO DESDE ELLA MISMA.
    static InetAddress resolve(String host, boolean ipv6, int interfaceIndex) throws UnknownHostException {
        Ip literal = Ip.parse(host);
        if (literal != null) return (ipv6 ? literal.mapped() : literal).inet();
        if (interfaceIndex > 0 || !Diagnostics.selectedGuid().isBlank()) {
            Adapter.Snapshot adapters = AdapterFacts.capture();
            Adapter nic = interfaceIndex <= 0 ? Diagnostics.selected(adapters) : adapters.nics().stream()
                    .filter(adapter -> adapter.ifIndex() == interfaceIndex && adapter.up()).findFirst()
                    .orElseThrow(() -> new UnknownHostException("La conexión seleccionada no está disponible"));
            List<Ip> resolvers = new ArrayList<>(nic.dnsV4());
            resolvers.addAll(nic.dnsV6());
            // EL BOOTSTRAP DNS COMPARTE EL ORIGEN DE LA PRUEBA; NO CONSULTA OTRA NIC SI FALLA.
            for (Ip resolver: resolvers) {
                try {
                    Diagnostics.Source source = Diagnostics.source(adapters, resolver.inet(), nic.ifIndex());
                    Result result = query(source.interfaceIndex(), Ip.of(source.address()), resolver, host,
                            ipv6 ? "AAAA" : "A", TIMEOUTS.dnsMs);
                    for (String answer: result.answers()) {
                        Ip address = Ip.parse(answer);
                        if (address != null && address.v6() == ipv6) return address.inet();
                    }
                } catch (IllegalArgumentException unavailable) { /* EL SIGUIENTE DNS PUEDE USAR OTRA FAMILIA EN LA MISMA NIC. */ }
            }
            throw new UnknownHostException("No se pudo resolver " + host + " por la interfaz seleccionada");
        }
        for (InetAddress a: InetAddress.getAllByName(host)) {
            if (ipv6 && a instanceof Inet6Address) return a;
            if (!ipv6 && a instanceof Inet4Address) return a;
        }
        throw new UnknownHostException(host + " has no " + (ipv6 ? "IPv6" : "IPv4") + " address");
    }
}
