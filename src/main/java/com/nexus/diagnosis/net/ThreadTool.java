package com.nexus.diagnosis.net;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

// HIGIENE DE HILOS COMPARTIDA: LA UNICA FABRICA DE HILOS DAEMON Y UN POOL DE BARRIDO ACOTADO Y REUTILIZABLE
// PARA LAS SONDAS MASIVAS (BARRIDO PING DEL /24 Y TRACEROUTE), QUE ANTES CADA LLAMADA RECREABA DESDE CERO.
public final class ThreadTool {
    // POOL DE BARRIDO: ACOTA LAS SONDAS EN VUELO (254 DEL /24 + SALTOS DEL TRACEROUTE) SIN RECREARSE POR LLAMADA
    private static final int SWEEP_THREADS = 64;
    private static final ExecutorService SWEEP = Executors.newFixedThreadPool(SWEEP_THREADS, daemon("nexus-sweep"));

    private ThreadTool() {}

    // FABRICA DE HILOS DAEMON CON EL NOMBRE DADO; UNICA EN TODO EL PROYECTO. CADA HILO LLEVA SU ORDINAL.
    public static ThreadFactory daemon(String name) {
        // SIN EL ORDINAL, LOS 64 HILOS DE BARRIDO COMPARTEN NOMBRE Y UN VOLCADO DE HILOS NO DISTINGUE CUAL ES CUAL
        AtomicInteger seq = new AtomicInteger();
        return r -> {
            Thread t = new Thread(r, name + '-' + seq.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
    }

    // POOL DE BARRIDO COMPARTIDO PARA SONDAS MASIVAS; NUNCA SE APAGA (VIVE CON EL PROCESO).
    public static ExecutorService sweep() {
        return SWEEP;
    }
}
