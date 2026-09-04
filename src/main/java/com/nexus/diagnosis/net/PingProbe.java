package com.nexus.diagnosis.net;

import com.nexus.diagnosis.win.IcmpEcho;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Acota conjuntamente DNS y eco ICMP para que un destino bloqueado no congele el monitor. */
public final class PingProbe {
    private static final ExecutorService RESOLVERS = Executors.newVirtualThreadPerTaskExecutor();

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

    public static double rtt(String host, boolean ipv6, int timeoutMs) {
        return measure(host, ipv6, timeoutMs).rtt();
    }

    public static Result measure(String host, boolean ipv6, int timeoutMs) {
        Result result = measure(host, ipv6, timeoutMs, IpTools::resolve, IcmpEcho::rtt);
        return new Result(result.address(), result.rtt(), result.sent(), result.sent() && IcmpEcho.available());
    }

    static Result measure(String host, boolean ipv6, int timeoutMs, Resolver resolver, Echo echo) {
        long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
        Future<InetAddress> resolved = RESOLVERS.submit(() -> resolver.resolve(host, ipv6));
        try {
            InetAddress address = resolved.get(timeoutMs, TimeUnit.MILLISECONDS);
            long remaining = (deadline - System.nanoTime()) / 1_000_000L;
            return new Result(address.getHostAddress(), remaining <= 0 ? -1 : echo.rtt(address, (int) remaining), remaining > 0, remaining > 0);
        } catch (ExecutionException | TimeoutException e) {
            return new Result("", -1, false, false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result("", -1, false, false);
        } finally {
            resolved.cancel(true);
        }
    }
}
