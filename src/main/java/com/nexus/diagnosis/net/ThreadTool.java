package com.nexus.diagnosis.net;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Higiene de hilos compartida: la unica fabrica de hilos daemon y un pool de barrido acotado y reutilizable
 * para las sondas masivas (barrido ping del /24 y traceroute), que antes cada llamada recreaba desde cero.
 */
public final class ThreadTool {
    // POOL DE BARRIDO: ACOTA LAS SONDAS EN VUELO (254 DEL /24 + SALTOS DEL TRACEROUTE) SIN RECREARSE POR LLAMADA
    private static final int SWEEP_THREADS = 64;
    private static final ExecutorService SWEEP = Executors.newFixedThreadPool(SWEEP_THREADS, daemon("nexus-sweep"));

    private ThreadTool() {
    }

    /**
     * Fabrica de hilos daemon con el nombre dado; unica en todo el proyecto. Cada hilo lleva su ordinal.
     */
    public static ThreadFactory daemon(String name) {
        // SIN EL ORDINAL, LOS 64 HILOS DE BARRIDO COMPARTEN NOMBRE Y UN VOLCADO DE HILOS NO DISTINGUE CUAL ES CUAL
        AtomicInteger seq = new AtomicInteger();
        return r -> {
            Thread t = new Thread(r, name + '-' + seq.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
    }

    /**
     * Pool de barrido compartido para sondas masivas; nunca se apaga (vive con el proceso).
     */
    public static ExecutorService sweep() {
        return SWEEP;
    }
}
