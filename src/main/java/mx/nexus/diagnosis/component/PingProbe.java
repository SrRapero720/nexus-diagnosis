package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.nativebridge.IcmpEcho;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.Locale;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Supplier;

/** Acota conjuntamente DNS y eco ICMP para que un destino bloqueado no congele el monitor. */
public final class PingProbe {
    @FunctionalInterface
    interface Resolver {
        InetAddress resolve(String host, boolean ipv6) throws IOException;
    }

    @FunctionalInterface
    interface Echo {
        double rtt(InetAddress address, int timeoutMs);
    }

    private PingProbe() {}

    /** Resultado de un eco: la IP sondeada (nula si el destino no resolvió), su RTT (-1 sin respuesta) y si se envió. */
    public record Result(Ip address, double rtt, boolean sent, boolean icmp) {}
    private record Request(String host, boolean ipv6, int timeoutMs) {}

    /** Mide un destino deduciendo si es IPv6 por su literal. */
    public static Result measure(String address, int interfaceIndex, int timeoutMs) {
        Ip literal = Ip.parse(address);
        return measure(address, literal != null && literal.v6(), interfaceIndex, timeoutMs);
    }

    /** Mide un destino por dirección o nombre en una interfaz concreta. */
    public static Result measure(String address, boolean ipv6, int interfaceIndex, int timeoutMs) {
        if (!IcmpEcho.available()) return new Result(null, -1, false, false);
        try {
            if (Ip.parse(address) == null) return measure(address, ipv6, timeoutMs,
                    (host, family) -> DnsCheck.resolve(host, family, interfaceIndex), (target, budget) -> {
                Diagnostics.Source source = Diagnostics.source(AdapterFacts.capture(), target, interfaceIndex);
                IcmpEcho.Reply reply = Diagnostics.echo(source.interfaceIndex(), source.address(), target, 128, budget);
                return reply.reached() ? reply.ms() : -1;
            });
            InetAddress target = DnsCheck.resolve(address, ipv6);
            Diagnostics.Source source = Diagnostics.source(AdapterFacts.capture(), target, interfaceIndex);
            IcmpEcho.Reply reply = Diagnostics.echo(source.interfaceIndex(), source.address(), target, 128, timeoutMs);
            return new Result(Ip.of(target), reply.reached() ? reply.ms() : -1, reply.sent(), true);
        } catch (UnknownHostException | IllegalArgumentException | IllegalStateException unavailable) {
            return new Result(null, -1, false, false);
        }
    }

    /** Mide un destino con la interfaz de pruebas vigente. */
    public static Result measure(String host, boolean ipv6, int timeoutMs) {
        return measure(host, ipv6, timeoutMs, true);
    }

    /** Mide un destino con la interfaz de pruebas vigente, con {@code reuse} reutiliza una medición reciente. */
    public static Result measure(String host, boolean ipv6, int timeoutMs, boolean reuse) {
        if (host == null || host.isBlank() || timeoutMs <= 0) return new Result(null, -1, false, false);
        Ip literal = Ip.parse(host);
        String normalized = literal == null ? host.strip().toLowerCase(Locale.ROOT) : literal.text();
        Supplier<Result> measurement = () -> {
            if (literal != null) {
                try {
                    InetAddress destination = DnsCheck.resolve(host, ipv6);
                    boolean sent = IcmpEcho.available();
                    return new Result(Ip.of(destination), sent ? Diagnostics.rtt(destination, timeoutMs, reuse) : -1, sent, sent);
                } catch (UnknownHostException | IllegalArgumentException invalidScope) { return new Result(null, -1, false, false); }
            }
            Result result = measure(host, ipv6, timeoutMs, DnsCheck::resolve, (destination, timeout) -> Diagnostics.rtt(destination, timeout, reuse));
            boolean sent = result.sent() && IcmpEcho.available();
            return new Result(result.address(), result.rtt(), sent, sent);
        };
        return reuse ? Diagnostics.measure(new Request(normalized, ipv6, timeoutMs), Duration.ofMillis(100), measurement) : measurement.get();
    }

    static Result measure(String host, boolean ipv6, int timeoutMs, Resolver resolver, Echo echo) {
        if (timeoutMs <= 0) throw new IllegalArgumentException("Ping timeout must be positive");
        long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
        try {
            // EL DNS DEL SISTEMA IGNORA LA INTERRUPCION: CORRE EN LA VISTA DNS ACOTADA Y LA RONDA SOLO ESPERA SU PLAZO
            InetAddress address = DnsCheck.await(DnsCheck.lookup(() -> resolver.resolve(host, ipv6)), timeoutMs);
            long remaining = (deadline - System.nanoTime()) / 1_000_000L;
            return new Result(Ip.of(address), remaining <= 0 ? -1 : echo.rtt(address, (int) remaining), remaining > 0, remaining > 0);
        } catch (IOException | RejectedExecutionException | IllegalArgumentException unresolved) {
            return new Result(null, -1, false, false);
        }
    }
}
