package com.nexus.diagnosis.net;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Pruebas de ETW: la sonda de capacidad debe ser coherente con la elevacion, y la muestra acotada
 * ({@link Etw#sample()}) debe dar un resultado honesto sin elevacion (StartTraceW deniega, started=false con un
 * codigo Win32 real) y no dejar la sesion colgada (dos muestras seguidas dan el mismo veredicto). El caso
 * elevado que si arranca la sesion no se automatiza (necesita un token de administrador o Performance Log Users).
 */
class EtwTest {

    @Test
    void capabilityIsCoherentWithElevation() {
        Etw.EtwCapability cap = Etw.probe();
        assertNotNull(cap.reason(), "reason must never be null");
        if (cap.available()) {
            // DISPONIBLE IMPLICA ELEVADO O MIEMBRO DE Performance Log Users
            assertTrue(Privilege.elevated() || Privilege.memberOf("S-1-5-32-559"),
                    "ETW available must imply elevation or Performance Log Users membership");
        } else {
            assertFalse(Privilege.elevated(), "a non-available capability cannot come from an elevated process");
        }
    }

    @Test
    @Timeout(30)
    void sampleIsHonestAndCleansUp() {
        assumeTrue(Etw.available(), "ETW trace-control APIs not bound (non-Windows?)");
        Etw.Sample s = Etw.sample();
        assertNotNull(s);
        LOGGER.info("ETW sample: started={} providerEnabled={} code={} elapsed={} buffers={} written={} lost={} rtLost={} (elevated={})",
                s.started(), s.providerEnabled(), s.code(), s.elapsedMs(), s.numberOfBuffers(), s.buffersWritten(),
                s.eventsLost(), s.realtimeLost(), Privilege.elevated());
        if (s.started()) {
            // ARRANCAR UNA SESION IMPLICA ELEVACION O Performance Log Users; LOS CONTADORES SON NO NEGATIVOS
            assertTrue(Privilege.elevated() || Privilege.memberOf("S-1-5-32-559"),
                    "an ETW session can only start when elevated or in Performance Log Users");
            assertEquals(0, s.code(), "a started session reports no failure code");
            assertTrue(s.buffersWritten() >= 0 && s.eventsLost() >= 0 && s.numberOfBuffers() >= 0);
        } else {
            // SIN PERMISO: StartTraceW DEVUELVE UN CODIGO WIN32 REAL (TIPICAMENTE ERROR_ACCESS_DENIED = 5)
            assertNotEquals(0, s.code(), "a denied start must carry a real Win32 code");
            assertFalse(s.providerEnabled(), "a session that never started cannot have enabled a provider");
        }
        // LA SEGUNDA MUESTRA DEBE DAR EL MISMO VEREDICTO: SI LA PRIMERA DEJARA UNA SESION COLGADA, ESTA VERIA ALREADY_EXISTS
        Etw.Sample again = Etw.sample();
        assertEquals(s.started(), again.started(), "a leaked session would change the second sample's verdict");
    }

    @Test
    void eventRecordIdOffsetFixture() {
        // FIXTURE EN MEMORIA PLANA: EL MISMO LECTOR DEL CALLBACK LEE EventDescriptor.Id EN EL OFFSET ABSOLUTO 40 (SIN ETW)
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment rec = ar.allocate(112, 8);
            rec.set(JAVA_SHORT, 40, (short) 1300);
            assertEquals(1300, Etw.readEventId(rec));
            // EL id ES USHORT: UN VALOR ALTO DEBE LEERSE SIN SIGNO, NO NEGATIVO
            rec.set(JAVA_SHORT, 40, (short) 0xF00D);
            assertEquals(0xF00D, Etw.readEventId(rec));
        }
    }

    @Test
    @Timeout(30)
    void eventsAreHonestAndCleanUp() {
        assumeTrue(Etw.eventsAvailable(), "ETW consumer APIs (OpenTraceW/ProcessTrace/CloseTrace) not bound (non-Windows?)");
        Etw.Events e = Etw.events();
        assertNotNull(e);
        LOGGER.info("ETW events: started={} code={} elapsed={} eventsSeen={} distinctIds={} (elevated={})",
                e.started(), e.code(), e.elapsedMs(), e.eventsSeen(), e.histogram().size(), Privilege.elevated());
        // FASE 2: mapped SE PONE EXACTAMENTE CUANDO EL CONSUMIDOR ARRANCO (SE APLICO LA TABLA DEL MANIFIESTO)
        assertEquals(e.started(), e.mapped(), "mapped is set exactly when the consumer ran");
        if (e.started()) {
            // CONSUMIR IMPLICA ELEVACION O Performance Log Users; EL HISTOGRAMA NO SUPERA EL TOPE
            assertTrue(Privilege.elevated() || Privilege.memberOf("S-1-5-32-559"),
                    "an ETW consumer can only run when elevated or in Performance Log Users");
            assertEquals(0, e.code(), "a running consumer reports no failure code");
            assertTrue(e.histogram().size() <= Etw.MAX_HISTOGRAM_IDS, "the histogram is capped");
            assertTrue(e.eventsSeen() >= 0);
            // LOS CONTADORES MAPEADOS SON SUBCONJUNTOS DEL TOTAL DE EVENTOS: NUNCA LO SUPERAN
            assertTrue(e.retrans() + e.rstIn() + e.rstOut() + e.connFail() <= e.eventsSeen(),
                    "mapped counters are subsets of the events seen");
        } else {
            // SIN PERMISO: EL CODIGO WIN32 ES REAL Y NO SE VIO NINGUN EVENTO
            assertNotEquals(0, e.code(), "a denied consumer must carry a real Win32 code");
            assertEquals(0, e.eventsSeen());
            assertTrue(e.histogram().isEmpty());
            assertEquals(0, e.retrans() + e.rstIn() + e.rstOut() + e.connFail(), "a denied consumer maps nothing");
        }
        // SEGUNDA CORRIDA: MISMO VEREDICTO — UNA SESION COLGADA HARIA QUE LA SEGUNDA VIERA ALREADY_EXISTS
        Etw.Events again = Etw.events();
        assertEquals(e.started(), again.started(), "a leaked session would change the second verdict");
    }

    @Test
    void mappedCountersSumTheManifestIdsFromTheFullHistogram() {
        // HISTOGRAMA ARTESANAL CON LOS IDS DEL MANIFIESTO DE ESTA MAQUINA (docs/X8.md, FASE 2); SIN ETW NI ELEVACION
        int[] h = new int[1 << 16];
        h[1186] = 2;    // REINTENTO DE CONEXION (SYN)
        h[1187] = 5;    // REINTENTO DE DATOS
        h[1479] = 3;    // RST SALIENTE
        h[1184] = 4;    // RST ENTRANTE (CONEXION TERMINADA)
        h[1045] = 1;    // FALLO DE CONEXION: TIMEOUT DEL SYN
        h[1183] = 6;    // FALLO DE CONEXION: RST RECIBIDO
        h[9999] = 99;   // ID NO MAPEADO: NO DEBE SUMAR A NINGUN CONTADOR
        Etw.Mapped m = Etw.mapCounters(h);
        assertEquals(7, m.retrans(), "retrans = 1186 + 1187");
        assertEquals(4, m.rstIn(), "rstIn = 1184");
        assertEquals(3, m.rstOut(), "rstOut = 1479");
        assertEquals(7, m.connFail(), "connFail = 1045 + 1183");
    }

    @Test
    void mappedCountersAreZeroOnAnEmptyHistogram() {
        Etw.Mapped m = Etw.mapCounters(new int[1 << 16]);
        assertEquals(0, m.retrans() + m.rstIn() + m.rstOut() + m.connFail(), "an empty histogram maps to no findings");
    }
}
