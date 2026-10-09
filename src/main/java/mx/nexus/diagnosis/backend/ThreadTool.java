package mx.nexus.diagnosis.backend;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

// HIGIENE DE HILOS COMPARTIDA: LA UNICA FABRICA DE HILOS DAEMON Y UN POOL DE BARRIDO ACOTADO Y REUTILIZABLE
// PARA LAS SONDAS MASIVAS (BARRIDO PING DEL /24 Y TRACEROUTE), QUE ANTES CADA LLAMADA RECREABA DESDE CERO.
public final class ThreadTool {
    // UN HILO OCIOSO MAS DE ESTE TIEMPO SE LIBERA (PILA NATIVA + TLAB); EL POOL LO RECREA EN LA SIGUIENTE TAREA
    private static final long IDLE_SECONDS = 30;
    // POOL DE BARRIDO: ACOTA LAS SONDAS EN VUELO (254 DEL /24 + SALTOS DEL TRACEROUTE) SIN RECREARSE POR LLAMADA
    private static final int SWEEP_THREADS = 64;
    private static final ExecutorService SWEEP = pool("nexus-sweep", SWEEP_THREADS);
    // DNS DEL SISTEMA PUEDE IGNORAR LA INTERRUPCION: SIN COLA, UN RESOLVER ATASCADO NUNCA ACUMULA PETICIONES.
    private static final ExecutorService DNS = new ThreadPoolExecutor(0, 16, 30, TimeUnit.SECONDS,
            new SynchronousQueue<>(), daemon("nexus-dns"));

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

    // POOL FIJO DE HILOS DAEMON (COLA SIN LIMITE, COMO newFixedThreadPool) CUYOS HILOS OCIOSOS EXPIRAN.
    public static ExecutorService pool(String name, int threads) {
        ThreadPoolExecutor pool = new ThreadPoolExecutor(threads, threads, IDLE_SECONDS, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(), daemon(name));
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    // POOL DE BARRIDO COMPARTIDO PARA SONDAS MASIVAS; NUNCA SE APAGA (VIVE CON EL PROCESO).
    public static ExecutorService sweep() {
        return SWEEP;
    }

    public static ExecutorService dns() { return DNS; }
}
