package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.backend.result.DnsAggregate;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeoutException;

// COMPROBACION DE RESOLVERS SOBRE DNSJAVA: ARMA LA CONSULTA CON EL TIPO PARAMETRIZADO, LA ENVIA POR UDP (CON REINTENTO
// AUTOMATICO POR TCP SI LA RESPUESTA LLEGA TRUNCADA), MIDE EL RTT Y CLASIFICA EL RESULTADO (NOERROR/NXDOMAIN/SERVFAIL/REFUSED/TIMEOUT).
public final class DnsCheck {
    private DnsCheck() {}
    private record Query(int interfaceIndex, String source, String resolver, String name, int type, boolean dnssec, int timeoutMs) {}

    // DESENLACE DE UNA CONSULTA: LA RESPUESTA LLEGO (CUALQUIER RCODE) O NO (TIMEOUT/ERROR DE RED).
    public enum Status {OK, NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT, ERROR}

    // RESULTADO DE UNA CONSULTA: ESTADO, RTT EN MS, BANDERA AD (RESOLVER VALIDANTE), PRESENCIA DE RRSIG
    // Y LAS RESPUESTAS EN FORMA DE TEXTO (PARA A/AAAA ES LA PROPIA IP). OK() INDICA QUE HUBO RESPUESTA.
    public record Result(Status status, double ms, boolean ad, boolean rrsig, List<String> answers) {
        public boolean ok() {
            return status != Status.TIMEOUT && status != Status.ERROR;
        }
    }

    // CONSTRUYE UN RESOLVER DNSJAVA CONTRA LA IP DADA EN EL PUERTO 53, CON EL TIMEOUT INDICADO.
    // ACEPTA IPV6 CON O SIN CORCHETES; NUNCA CONSULTA LA CONFIGURACION DE RESOLVERS DEL SISTEMA.
    public static SimpleResolver resolver(String ip, int timeoutMs) throws UnknownHostException {
        // CORCHETES DE IPv6 LITERAL: InetAddress NO LOS ADMITE, SE QUITAN ANTES DE RESOLVER
        String clean = ip.trim();
        if (clean.startsWith("[") && clean.endsWith("]")) clean = clean.substring(1, clean.length() - 1);
        InetAddress address;
        try { address = InetAddress.ofLiteral(clean); }
        catch (IllegalArgumentException invalid) { throw new UnknownHostException("DNS resolver must be an IP literal: " + clean); }
        SimpleResolver res = new SimpleResolver(new InetSocketAddress(address, 53));
        res.setTimeout(Duration.ofMillis(Math.max(1, timeoutMs)));
        return res;
    }

    // ENVIA UNA CONSULTA Y DEVUELVE EL RESULTADO CLASIFICADO. DNSJAVA REINTENTA POR TCP SI
    // EL BIT TC VIENE ACTIVO. CON DOBIT ADJUNTA OPT/EDNS0 CON DO PARA PEDIR VALIDACION DNSSEC.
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

    // CONSULTA UN TIPO DE REGISTRO CONTRA UN RESOLVER (POR IP) MIDIENDO EL RTT. TIPO DESCONOCIDO CAE A A.
    public static Result query(String resolverIp, String name, String type, int timeoutMs) {
        return query(resolverIp, name, type, timeoutMs, false);
    }

    public static Result query(int interfaceIndex, String sourceIp, String resolverIp, String name, String type,
                               int timeoutMs) {
        return query(interfaceIndex, sourceIp, resolverIp, name, type, timeoutMs, false);
    }

    // IGUAL QUE #QUERY PERO CON BIT DO (DNSSEC), PARA MEDIR LA LATENCIA Y LEER AD/RRSIG.
    public static Result queryDnssec(String resolverIp, String name, String type, int timeoutMs) {
        return query(resolverIp, name, type, timeoutMs, true);
    }

    private static Result query(String resolverIp, String name, String type, int timeoutMs, boolean dnssec) {
        if (!Diagnostics.selectedGuid().isBlank()) {
            try {
                Diagnostics.Source source = Diagnostics.requireRoute(InetAddress.ofLiteral(resolverIp));
                return query(source.interfaceIndex(), source.address().getHostAddress(), resolverIp, name, type, timeoutMs, dnssec);
            } catch (IllegalArgumentException unavailable) { return new Result(Status.ERROR, -1, false, false, List.of()); }
        }
        return query(-1, "", resolverIp, name, type, timeoutMs, dnssec);
    }

    private static Result query(int interfaceIndex, String sourceIp, String resolverIp, String name, String type, int timeoutMs, boolean dnssec) {
        if (resolverIp == null || name == null || name.isBlank() || type == null || timeoutMs < 1)
            return new Result(Status.ERROR, -1, false, false, List.of());
        try {
            int recordType = xtype(type);
            return Diagnostics.measure(new Query(interfaceIndex, sourceIp, resolverIp, name.toLowerCase(Locale.ROOT), recordType, dnssec, timeoutMs), Duration.ofMillis(500), () -> {
                try {
                    SimpleResolver resolver = resolver(resolverIp, timeoutMs);
                    if (sourceIp != null && !sourceIp.isBlank()) {
                        InetAddress source = Diagnostics.scoped(IpTools.parseIp(sourceIp), interfaceIndex);
                        InetAddress destination = resolver.getAddress().getAddress();
                        if (source == null || source.getAddress().length != destination.getAddress().length)
                            return new Result(Status.ERROR, -1, false, false, List.of());
                        Diagnostics.requireRoute(interfaceIndex, source, destination);
                        resolver.setLocalAddress(source);
                    }
                    return ask(resolver, name, recordType, dnssec);
                } catch (UnknownHostException | IllegalArgumentException e) { return new Result(Status.ERROR, -1, false, false, List.of()); }
            });
        } catch (IllegalArgumentException invalid) { return new Result(Status.ERROR, -1, false, false, List.of()); }
    }

    // COMPRUEBA VARIOS TIPOS DE REGISTRO CONTRA UN HOSTNAME POR EL RESOLVER DADO: SUMA LOS MS DE LOS QUE
    // RESPONDEN Y CUENTA OK/TOTAL. ADEMAS LANZA UNA CONSULTA CON BIT DO (PRIMER TIPO) PARA LA LATENCIA DNSSEC.
    public static DnsAggregate check(String resolverIp, String name, List<String> types, int timeoutMs) {
        return check(-1, "", resolverIp, name, types, timeoutMs);
    }

    public static DnsAggregate check(int interfaceIndex, String sourceIp, String resolverIp, String name, List<String> types, int timeoutMs) {
        int ok = 0, total = 0;
        double sumMs = 0;
        for (String type: types) {
            total++;
            Result r = interfaceIndex > 0 ? query(interfaceIndex, sourceIp, resolverIp, name, type, timeoutMs, false)
                    : query(resolverIp, name, type, timeoutMs, false);
            if (r.ok()) {
                ok++;
                sumMs += r.ms();
            }
        }
        // LATENCIA DNSSEC: UNA CONSULTA CON DO SOBRE EL PRIMER TIPO CONFIGURADO (A SI NO HAY NINGUNO)
        String firstType = types.isEmpty() ? "A" : types.get(0);
        Result dnssec = interfaceIndex > 0 ? query(interfaceIndex, sourceIp, resolverIp, name, firstType, timeoutMs, true)
                : query(resolverIp, name, firstType, timeoutMs, true);
        return new DnsAggregate(ok, total, sumMs, dnssec.ok() ? dnssec.ms() : -1, dnssec.ad(),
                dnssec.status() == Status.SERVFAIL);
    }

    // UN TIPO DESCONOCIDO NO SE TRANSFORMA EN UNA CONSULTA DISTINTA DE LA SOLICITADA.
    public static int xtype(String type) {
        int t = type == null ? -1 : Type.value(type.toUpperCase(Locale.ROOT));
        if (t < 0) throw new IllegalArgumentException("Unknown DNS record type: " + type);
        return t;
    }
}
