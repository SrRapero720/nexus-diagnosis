package mx.nexus.diagnosis.backend;

import mx.nexus.diagnosis.nativebridge.IcmpEcho;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.Locale;
import java.util.function.Supplier;
import java.util.concurrent.*;

// ACOTA CONJUNTAMENTE DNS Y ECO ICMP PARA QUE UN DESTINO BLOQUEADO NO CONGELE EL MONITOR.
public final class PingProbe {
    private static final ExecutorService RESOLVERS = new ThreadPoolExecutor(4, 4, 0, TimeUnit.MILLISECONDS,
            new SynchronousQueue<>(), ThreadTool.daemon("nexus-ping-resolve"));

    @FunctionalInterface
    interface Resolver {
        InetAddress resolve(String host, boolean ipv6) throws UnknownHostException;
    }

    @FunctionalInterface
    interface Echo {
        double rtt(InetAddress address, int timeoutMs);
    }

    private PingProbe() {}

    public record Result(String address, double rtt, boolean sent, boolean icmp) {}
    private record Request(String host, boolean ipv6, int timeoutMs) {}

    public static Result measure(String address, int interfaceIndex, int timeoutMs) {
        return measure(address, IpTools.isV6Literal(address), interfaceIndex, timeoutMs);
    }

    public static Result measure(String address, boolean ipv6, int interfaceIndex, int timeoutMs) {
        if (!IcmpEcho.available()) return new Result(address, -1, false, false);
        try {
            if (!IpTools.isIp(address)) return measure(address, ipv6, timeoutMs,
                    (host, family) -> IpTools.resolve(host, family, interfaceIndex), (target, budget) -> {
                Diagnostics.Source source = Diagnostics.source(AdapterFacts.capture(), target, interfaceIndex);
                IcmpEcho.Reply reply = Diagnostics.echo(source.interfaceIndex(), source.address(), target, 128, budget);
                return reply.reached() ? reply.ms() : -1;
            });
            InetAddress target = IpTools.resolve(address, ipv6);
            Diagnostics.Source source = Diagnostics.source(AdapterFacts.capture(), target, interfaceIndex);
            IcmpEcho.Reply reply = Diagnostics.echo(source.interfaceIndex(), source.address(), target, 128, timeoutMs);
            return new Result(address, reply.reached() ? reply.ms() : -1, reply.sent(), true);
        } catch (UnknownHostException | IllegalArgumentException | IllegalStateException unavailable) {
            return new Result(address, -1, false, false);
        }
    }

    public static Result measure(String host, boolean ipv6, int timeoutMs) {
        return measure(host, ipv6, timeoutMs, true);
    }

    public static Result measure(String host, boolean ipv6, int timeoutMs, boolean reuse) {
        if (host == null || host.isBlank() || timeoutMs <= 0) return new Result("", -1, false, false);
        InetAddress literal = IpTools.parseIp(host);
        String normalized = literal == null ? host.strip().toLowerCase(Locale.ROOT)
                : literal.getHostAddress() + (host.contains("%") ? host.substring(host.indexOf('%')) : "");
        Supplier<Result> measurement = () -> {
            if (literal != null) {
                try {
                    InetAddress destination = IpTools.resolve(host, ipv6);
                    boolean sent = IcmpEcho.available();
                    return new Result(destination.getHostAddress(), sent ? Diagnostics.rtt(destination, timeoutMs, reuse) : -1, sent, sent);
                } catch (UnknownHostException | IllegalArgumentException invalidScope) { return new Result("", -1, false, false); }
            }
            Result result = measure(host, ipv6, timeoutMs, IpTools::resolve, (destination, timeout) -> Diagnostics.rtt(destination, timeout, reuse));
            boolean sent = result.sent() && IcmpEcho.available();
            return new Result(result.address(), result.rtt(), sent, sent);
        };
        return reuse ? Diagnostics.measure(new Request(normalized, ipv6, timeoutMs), Duration.ofMillis(100), measurement) : measurement.get();
    }

    static Result measure(String host, boolean ipv6, int timeoutMs, Resolver resolver, Echo echo) {
        if (timeoutMs <= 0) throw new IllegalArgumentException("Ping timeout must be positive");
        long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
        Future<InetAddress> resolved;
        try { resolved = RESOLVERS.submit(() -> resolver.resolve(host, ipv6)); }
        catch (RejectedExecutionException busy) { return new Result("", -1, false, false); }
        try {
            InetAddress address = resolved.get(timeoutMs, TimeUnit.MILLISECONDS);
            long remaining = (deadline - System.nanoTime()) / 1_000_000L;
            return new Result(address.getHostAddress(), remaining <= 0 ? -1 : echo.rtt(address, (int) remaining), remaining > 0, remaining > 0);
        } catch (ExecutionException | TimeoutException | IllegalArgumentException e) {
            return new Result("", -1, false, false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result("", -1, false, false);
        } finally {
            resolved.cancel(true);
        }
    }
}
