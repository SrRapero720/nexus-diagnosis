package com.nexus.diagnosis.net;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.xbill.DNS.DClass;
import org.xbill.DNS.ExtendedFlags;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Resolver;
import org.xbill.DNS.Section;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Type;

/**
 * Comprobacion de resolvers sobre dnsjava: arma la consulta con el tipo parametrizado, la envia por UDP
 * (con reintento automatico por TCP si la respuesta llega truncada), mide el RTT y clasifica el resultado
 * (NOERROR/NXDOMAIN/SERVFAIL/REFUSED/timeout). Soporta cualquier tipo de registro y el bit DO de DNSSEC.
 * Los resolvers se construyen con la IP explicita; nunca se usa el auto-descubrimiento de dnsjava.
 */
public final class DnsCheck {
    private DnsCheck() {}

    /** Desenlace de una consulta: la respuesta llego (cualquier rcode) o no (timeout/error de red). */
    public enum Status { OK, NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT, ERROR }

    /**
     * Resultado de una consulta: estado, RTT en ms, bandera AD (resolver validante), presencia de RRSIG
     * y las respuestas en forma de texto (para A/AAAA es la propia IP). {@code ok()} indica que hubo respuesta.
     */
    public record Result(Status status, double ms, boolean ad, boolean rrsig, List<String> answers) {
        public boolean ok() {
            return status != Status.TIMEOUT && status != Status.ERROR;
        }
    }

    /**
     * Agregado de una comprobacion multi-tipo: cuantos respondieron, cuantos se pidieron y la suma de sus RTT,
     * mas la latencia de una consulta con bit DO (DNSSEC), su bandera AD y si esa consulta cayo en SERVFAIL.
     */
    public record Aggregate(int ok, int total, double sumMs, double dnssecMs, boolean ad, boolean dnssecFail) {}

    /**
     * Construye un resolver dnsjava contra la IP dada en el puerto 53, con el timeout indicado.
     * Acepta IPv6 con o sin corchetes; nunca consulta la configuracion de resolvers del sistema.
     */
    public static SimpleResolver resolver(String ip, int timeoutMs) throws UnknownHostException {
        // CORCHETES DE IPv6 LITERAL: InetAddress NO LOS ADMITE, SE QUITAN ANTES DE RESOLVER
        String clean = ip.trim();
        if (clean.startsWith("[") && clean.endsWith("]")) clean = clean.substring(1, clean.length() - 1);
        SimpleResolver res = new SimpleResolver(new InetSocketAddress(InetAddress.getByName(clean), 53));
        res.setTimeout(Duration.ofMillis(Math.max(1, timeoutMs)));
        return res;
    }

    /**
     * Envia una consulta y devuelve el resultado clasificado. dnsjava reintenta por TCP si el bit TC viene
     * activo. Con {@code doBit} adjunta OPT/EDNS0 con DO para pedir validacion DNSSEC.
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
                if (r.getType() == Type.RRSIG) { rrsig = true; continue; }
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
        } catch (IOException e) {
            // SocketTimeoutException/InterruptedIOException = SIN RESPUESTA A TIEMPO; EL RESTO = ERROR DE RED O NOMBRE
            boolean timeout = e instanceof SocketTimeoutException || e instanceof InterruptedIOException;
            return new Result(timeout ? Status.TIMEOUT : Status.ERROR, -1, false, false, List.of());
        }
    }

    /** Consulta un tipo de registro contra un resolver (por IP) midiendo el RTT. Tipo desconocido cae a A. */
    public static Result query(String resolverIp, String name, String type, int timeoutMs) {
        try {
            return ask(resolver(resolverIp, timeoutMs), name, xtype(type), false);
        } catch (UnknownHostException e) {
            return new Result(Status.ERROR, -1, false, false, List.of());
        }
    }

    /** Igual que {@link #query} pero con bit DO (DNSSEC), para medir la latencia y leer AD/RRSIG. */
    public static Result queryDnssec(String resolverIp, String name, String type, int timeoutMs) {
        try {
            return ask(resolver(resolverIp, timeoutMs), name, xtype(type), true);
        } catch (UnknownHostException e) {
            return new Result(Status.ERROR, -1, false, false, List.of());
        }
    }

    /**
     * Comprueba varios tipos de registro contra un hostname por el resolver dado: suma los ms de los que
     * responden y cuenta ok/total. Ademas lanza una consulta con bit DO (primer tipo) para la latencia DNSSEC.
     */
    public static Aggregate check(String resolverIp, String name, List<String> types, int timeoutMs) {
        SimpleResolver res;
        try {
            res = resolver(resolverIp, timeoutMs);
        } catch (UnknownHostException e) {
            return new Aggregate(0, types.size(), 0, -1, false, false);
        }
        int ok = 0, total = 0;
        double sumMs = 0;
        for (String type: types) {
            total++;
            Result r = ask(res, name, xtype(type), false);
            if (r.ok()) {
                ok++;
                sumMs += r.ms();
            }
        }
        // LATENCIA DNSSEC: UNA CONSULTA CON DO SOBRE EL PRIMER TIPO CONFIGURADO (A SI NO HAY NINGUNO)
        int firstType = types.isEmpty() ? Type.A : xtype(types.get(0));
        Result dnssec = ask(res, name, firstType, true);
        return new Aggregate(ok, total, sumMs, dnssec.ok() ? dnssec.ms() : -1, dnssec.ad(),
                dnssec.status() == Status.SERVFAIL);
    }

    // NOMBRE DE TIPO A SU CODIGO DNS (A, AAAA, MX, TXT, NS, CNAME, ...); DESCONOCIDO CAE A A
    public static int xtype(String type) {
        int t = Type.value(type);
        return t < 0 ? Type.A : t;
    }
}
