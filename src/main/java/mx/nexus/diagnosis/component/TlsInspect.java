package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.config.NexusConfig.Ipv6;
import mx.nexus.diagnosis.data.TlsEvidence;
import mx.nexus.diagnosis.support.Threads;
import mx.nexus.diagnosis.support.Hex;
import mx.nexus.diagnosis.nativebridge.RootStore;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import javax.net.ssl.*;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.*;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static mx.nexus.diagnosis.config.NexusConfig.TIMEOUTS;

/** Detección de interceptación TLS contra las anclas de Eyeballs, sin privilegios. */
public final class TlsInspect {
    private static final Marker IT = MarkerManager.getMarker(TlsInspect.class.getSimpleName());
    private static final int PORT = 443;
    // ANCLA RECIENTE: NotBefore < 2 ANIOS ES SENAL DE APOYO DE INTERCEPTACION (LAS CA PUBLICAS SON VIEJAS)
    private static final long RECENT_DAYS = 730;

    // CONTEXTOS CONSTRUIDOS UNA VEZ: CAPTURA (CONFIA EN TODO), cacerts (BUNDLE JDK) Y TIENDA DE WINDOWS
    private static final SSLSocketFactory CAPTURE_TLS;
    private static final SSLSocketFactory CACERTS_TLS;
    private static final SSLSocketFactory WINDOWS_TLS;
    private static final Set<TrustAnchor> CACERTS_ANCHORS;
    private static final Set<TrustAnchor> WINDOWS_ANCHORS;
    // BASELINE PUBLICO PARA EL ORACULO 4a: SUJETOS Y SPKI DE LAS ANCLAS DE cacerts
    private static final Set<String> CACERTS_SUBJECTS = new HashSet<>();
    private static final Set<String> CACERTS_SPKI = new HashSet<>();
    private static final boolean WINDOWS_AVAILABLE;

    static {
        SSLSocketFactory capture = null, cacerts = null, windows = null;
        Set<TrustAnchor> caAnchors = new HashSet<>();
        Set<TrustAnchor> winAnchors = Set.of();
        boolean winAvail = false;
        try {
            // CAPTURA: TrustManager QUE ACEPTA TODO, SOLO PARA LEER LA CADENA Y EL PROTOCOLO/CIFRADO NEGOCIADOS
            SSLContext cap = SSLContext.getInstance("TLS");
            cap.init(null, new TrustManager[]{new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] chain, String authType) {}

                public void checkServerTrusted(X509Certificate[] chain, String authType) {}

                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }}, null);
            capture = cap.getSocketFactory();
            // cacerts: BUNDLE POR DEFECTO DEL JDK (VALIDACION REAL)
            TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
            tmf.init((KeyStore) null);
            TrustManager[] caTrust = tmf.getTrustManagers();
            SSLContext ca = SSLContext.getInstance("TLS");
            ca.init(null, caTrust, null);
            cacerts = ca.getSocketFactory();
            // VALIDACION Y RECUPERACION COMPARTEN LA MISMA INSTANTANEA DE CONFIANZA.
            for (TrustManager tm: caTrust) {
                if (tm instanceof X509TrustManager x) {
                    for (X509Certificate c: x.getAcceptedIssuers()) {
                        caAnchors.add(new TrustAnchor(c, null));
                        CACERTS_SUBJECTS.add(c.getSubjectX500Principal().getName());
                        CACERTS_SPKI.add(spki(c));
                    }
                }
            }
            // TIENDA DE WINDOWS (SunMSCAPI): VISTA EFECTIVA FUSIONADA QUE DECIDE LA CONFIANZA DEL SO
            KeyStore win = KeyStore.getInstance("Windows-ROOT");
            win.load(null, null);
            TrustManagerFactory wf = TrustManagerFactory.getInstance("PKIX");
            wf.init(win);
            SSLContext wc = SSLContext.getInstance("TLS");
            wc.init(null, wf.getTrustManagers(), null);
            windows = wc.getSocketFactory();
            Set<TrustAnchor> anchors = new HashSet<>();
            for (String alias: Collections.list(win.aliases()))
                if (win.isCertificateEntry(alias) && win.getCertificate(alias) instanceof X509Certificate x) anchors.add(new TrustAnchor(x, null));
            winAnchors = anchors;
            winAvail = true;
            LOGGER.info(IT, "TLS inspect ready (cacerts baseline={}, Windows-ROOT anchors={})", CACERTS_SPKI.size(), winAnchors.size());
        } catch (Exception e) {
            LOGGER.warn(IT, "TLS inspect init degraded (Windows-ROOT unavailable?)", e);
        }
        CAPTURE_TLS = capture;
        CACERTS_TLS = cacerts;
        WINDOWS_TLS = windows;
        CACERTS_ANCHORS = Set.copyOf(caAnchors);
        WINDOWS_ANCHORS = Set.copyOf(winAnchors);
        WINDOWS_AVAILABLE = winAvail;
    }

    private TlsInspect() {}

    /** Estado de interceptación por host, evaluado en el orden del clasificador. */
    public enum State {CLEAN, ANCHOR_GAP, DISTRUSTED_BY_WINDOWS, INTERCEPTED, UNTRUSTED_INTERCEPTOR, UNREACHABLE}

    /** Resultado por host con estado, detalle del criterio que disparó, campos de la cadena y ancla recuperada. */
    public record Chain(String host, State state, String detail, String leafSubject, String leafIssuer,
                        String leafIssuerOrg, int chainLen, String topSubject, String topIssuer,
                        Instant notBefore, Instant notAfter, String protocol, String cipher, String anchor) {}

    // VEREDICTO GLOBAL: PEOR ESTADO POR PRECEDENCIA, CON LOS HOSTS QUE LO DETERMINARON Y LOS CONTEOS.
    public record Verdict(List<Chain> chains, State overall, List<String> flaggedHosts) {
        /** Cuenta los hosts en el estado dado. */
        public long count(State s) {
            return chains.stream().filter(c -> c.state() == s).count();
        }
    }

    /** Indica si las tres pruebas TLS están disponibles (la de Windows exige el proveedor SunMSCAPI). */
    public static boolean available() {
        return CAPTURE_TLS != null && CACERTS_TLS != null;
    }

    /**
     * Inspecciona las anclas en paralelo (una por hilo del abanico) y agrega el veredicto.
     * La auditoría de raíces se pasa como parámetro porque T2 corre antes y alimenta el oráculo de origen de las raíces.
     */
    public static Verdict inspect(RootStore.Audit roots) {
        String[] hosts = Ipv6.ANCHORS.toArray(String[]::new);
        long deadline = System.nanoTime() + TIMEOUTS.tlsBudgetMs * 1_000_000L;
        int connectTimeout = TIMEOUTS.tlsConnectMs;
        int handshakeTimeout = TIMEOUTS.tlsHandshakeMs;
        // UN HOST CON DNS/TLS COLGADO SOLO RETIENE SU HILO DEL ABANICO: LA RONDA SE CORTA EN SU PRESUPUESTO Y LO CANCELA
        ExecutorService probes = Threads.fanout();
        List<Future<Chain>> futs = new ArrayList<>(hosts.length);
        List<CloseableProbe> tasks = new ArrayList<>(hosts.length);
        for (String host: hosts) {
            CloseableProbe task = new CloseableProbe(host, roots, deadline, connectTimeout, handshakeTimeout);
            tasks.add(task);
            futs.add(probes.submit(task));
        }

        List<Chain> chains = new ArrayList<>(hosts.length);
        for (int i = 0; i < hosts.length; i++) {
            try {
                long ms = Math.max(0, (deadline - System.nanoTime()) / 1_000_000);
                chains.add(futs.get(i).get(ms, TimeUnit.MILLISECONDS));
            } catch (TimeoutException | ExecutionException e) {
                futs.get(i).cancel(true);
                tasks.get(i).close();
                chains.add(new Chain(hosts[i], State.UNREACHABLE, "tiempo de espera de la sonda agotado", "", "", "", 0, "", "",
                        null, null, "", "", ""));
            } catch (InterruptedException e) {
                futs.get(i).cancel(true);
                tasks.get(i).close();
                Thread.currentThread().interrupt();
                chains.add(new Chain(hosts[i], State.UNREACHABLE, "sonda interrumpida", "", "", "", 0, "", "",
                        null, null, "", "", ""));
            }
        }
        for (CloseableProbe task: tasks) task.close();
        for (Future<Chain> fut: futs) fut.cancel(true);
        return verdict(chains);
    }

    // ===================== CLASIFICADOR PURO =====================

    // DECISION PURA A PARTIR DE LA EVIDENCIA Y LA AUDITORIA; AISLADA PARA PROBARLA CON CADENAS SINTETICAS
    static Chain classify(TlsEvidence e, RootStore.Audit roots) {
        State state;
        String detail;
        // 1) LA CAPTURA FALLA: INALCANZABLE. SE DISTINGUE TCP CAIDO DE HANDSHAKE ABORTADO (FIRMA DE BLOQUEO)
        if (!e.tcpConnected() || !e.captureHandshake()) {
            state = State.UNREACHABLE;
            detail = !e.tcpConnected() ? "Conexión TCP rechazada o agotada en :443"
                    : "TCP conectado, pero se interrumpió la negociación TLS (RST/protocolo), indicio de bloqueo o inyección";
        } else if (!e.windowsAvailable()) {
            // SIN TIENDA DE WINDOWS NO SE PUEDE DISCRIMINAR: cacerts DECIDE ENTRE LIMPIO Y INTERCEPTOR NO CONFIABLE
            state = e.cacertsOk() ? State.CLEAN : State.UNTRUSTED_INTERCEPTOR;
            detail = "Windows-ROOT no disponible; clasificación basada solo en cacerts";
        } else if (e.cacertsOk() && e.windowsOk()) {
            state = State.CLEAN;
            detail = "válida según cacerts y Windows";
        } else if (e.cacertsOk()) {
            // cacerts OK + WINDOWS FALLA: UNA RAIZ QUE EL JDK AUN TRAE PERO WINDOWS/GP QUITO O DESCONFIA
            state = State.DISTRUSTED_BY_WINDOWS;
            detail = "cacerts confía, pero el almacén de Windows rechaza. Ancla: " + anchorName(e);
        } else if (e.windowsOk()) {
            // WINDOWS OK + cacerts FALLA: SE DISCRIMINA CON ORACULOS REALES SOBRE EL ANCLA RECUPERADA
            if (e.anchorInCacerts()) {
                // 4a) MISMA CA, DISTINTA GENERACION DE RAIZ: cacerts DESACTUALIZADO, NUNCA INTERCEPTACION
                state = State.ANCHOR_GAP;
                detail = "cacerts desactualizado: el ancla coincide con una CA pública por sujeto/SPKI: " + anchorName(e);
            } else {
                List<String> fired = new ArrayList<>();
                if (RootStore.matchesInspector(e.anchorSubject()) || RootStore.matchesInspector(e.anchorOrg()))
                    fired.add("nombre de fabricante");
                if (roots != null && roots.userInstalledSpki(e.anchorSpki()))
                    fired.add("raíz instalada por el usuario");
                if (e.anchorNotBefore() != null && e.anchorNotBefore().isAfter(Instant.now().minus(Duration.ofDays(RECENT_DAYS))))
                    fired.add("NotBefore reciente");
                if (!fired.isEmpty()) {
                    // 4b) ANCLA NO PUBLICA CON SENAL DE INTERCEPTACION: SE INFORMA CON EL ANCLA Y LOS CRITERIOS
                    state = State.INTERCEPTED;
                    detail = "interceptación local. Ancla: " + anchorName(e) + " [" + String.join(", ", fired) + "]";
                } else {
                    // 4c) NI PUBLICA NI CON SENAL CLARA: NO SE ADIVINA, EL AUDITOR LA LISTA APARTE
                    state = State.ANCHOR_GAP;
                    detail = "inconcluso: ancla exclusiva de Windows sin coincidencia pública ni indicio de fabricante: " + anchorName(e);
                }
            }
        } else {
            // 5) AMBAS VALIDACIONES FALLAN CON CAPTURA OK: INTERCEPTOR CUYA RAIZ NI SIQUIERA ESTA EN WINDOWS, O MITM
            state = State.UNTRUSTED_INTERCEPTOR;
            detail = "cadena rechazada por cacerts y Windows. Emisor capturado: " + e.leafIssuer();
        }
        return new Chain(e.host(), state, detail, e.leafSubject(), e.leafIssuer(), e.leafIssuerOrg(),
                e.chainLen(), e.topSubject(), e.topIssuer(), e.notBefore(), e.notAfter(),
                e.protocol(), e.cipher(), anchorName(e));
    }

    // AGREGA EL VEREDICTO GLOBAL: PEOR ESTADO POR PRECEDENCIA; UNREACHABLE SOLO CUENTA SI TODOS LO SON
    static Verdict verdict(List<Chain> chains) {
        boolean allUnreachable = true;
        State worst = State.CLEAN;
        for (Chain c: chains) {
            if (c.state() != State.UNREACHABLE) allUnreachable = false;
            if (c.state() != State.UNREACHABLE && rank(c.state()) > rank(worst)) worst = c.state();
        }
        State overall = allUnreachable ? State.UNREACHABLE : worst;
        List<String> flagged = new ArrayList<>();
        for (Chain c: chains) if (c.state() == overall && overall != State.CLEAN) flagged.add(c.host());
        return new Verdict(chains, overall, flagged);
    }

    // PRECEDENCIA: UNTRUSTED_INTERCEPTOR > INTERCEPTED > DISTRUSTED_BY_WINDOWS > ANCHOR_GAP > CLEAN
    private static int rank(State s) {
        return switch (s) {
            case UNTRUSTED_INTERCEPTOR -> 5;
            case INTERCEPTED -> 4;
            case DISTRUSTED_BY_WINDOWS -> 3;
            case ANCHOR_GAP -> 2;
            case CLEAN -> 1;
            case UNREACHABLE -> 0;
        };
    }

    private static String anchorName(TlsEvidence e) {
        if (e.anchorSubject() == null || e.anchorSubject().isBlank()) return "(desconocido)";
        String cn = RootStore.cn(e.anchorSubject());
        return cn.isBlank() ? e.anchorSubject() : cn;
    }

    // ===================== RECOLECCION DE EVIDENCIA (RED) =====================

    // TRES HANDSHAKES A UN HOST: CAPTURA + cacerts + WINDOWS; ARMA LA EVIDENCIA CON EL ANCLA RECUPERADA POR PKIX
    private static TlsEvidence probe(String host, long deadline, int connectTimeout, int handshakeTimeout, CloseableProbe owner) {
        boolean tcp = false, captureHs = false, killed = false;
        X509Certificate[] presented = null;
        String protocol = "", cipher = "";
        // CAPTURA: SOCKET PROPIO PARA CRONOMETRAR EL TCP Y DISTINGUIR UN RST EN EL HANDSHAKE DE UN TCP CAIDO
        Socket sock = new Socket();
        owner.socket = sock;
        try {
            InetAddress destination = DnsCheck.resolve(host, null, -1, remainingTimeout(connectTimeout, deadline));
            Diagnostics.Source source = Diagnostics.requireRoute(destination);
            if (owner.epoch != Diagnostics.selectionEpoch()) throw new IOException("La interfaz de pruebas cambió.");
            if (source.address() != null) sock.bind(new InetSocketAddress(source.address(), 0));
            sock.connect(new InetSocketAddress(destination, PORT), remainingTimeout(connectTimeout, deadline));
            tcp = true;
            sock.setSoTimeout(remainingTimeout(handshakeTimeout, deadline));
            SSLSocket ssl = null;
            try {
                ssl = (SSLSocket) CAPTURE_TLS.createSocket(sock, host, PORT, true);
                SSLParameters p = ssl.getSSLParameters();
                p.setServerNames(List.of(new SNIHostName(host)));   // SIN endpoint HTTPS: LA CAPTURA NO VALIDA NADA
                ssl.setSSLParameters(p);
                ssl.startHandshake();
                SSLSession s = ssl.getSession();
                protocol = s.getProtocol();
                cipher = s.getCipherSuite();
                presented = Arrays.stream(s.getPeerCertificates()).filter(X509Certificate.class::isInstance)
                        .map(X509Certificate.class::cast).toArray(X509Certificate[]::new);
                captureHs = true;
            } catch (IOException hs) {
                // TCP ABRIO PERO EL HANDSHAKE MURIO: FIRMA DE BLOQUEO/INYECCION, NO UN PROBLEMA DE CERTIFICADO
                killed = true;
                LOGGER.debug(IT, "{} capture handshake killed", host, hs);
            } finally {
                closeQuiet(ssl);
            }
        } catch (IOException | IllegalArgumentException e) {
            LOGGER.debug(IT, "{} TCP connect failed", host, e);
        } finally {
            closeQuiet(sock);
        }

        if (!tcp || !captureHs || presented == null || presented.length == 0) {
            return new TlsEvidence(host, tcp, captureHs, killed, WINDOWS_AVAILABLE, false, false,
                    "", "", "", 0, "", "", null, null, protocol, cipher, "", "", "", null, false);
        }

        boolean cacertsOk = validate(host, CACERTS_TLS, deadline, connectTimeout, handshakeTimeout, owner);
        boolean windowsOk = WINDOWS_AVAILABLE && validate(host, WINDOWS_TLS, deadline, connectTimeout, handshakeTimeout, owner);

        // ANCLA REAL POR PKIX SOBRE LA CADENA PRESENTADA, SIN REVOCACION; SE PREFIERE LA TIENDA DE WINDOWS
        X509Certificate anchor = null;
        if (windowsOk) anchor = recoverAnchor(presented, WINDOWS_ANCHORS);
        if (anchor == null && cacertsOk) anchor = recoverAnchor(presented, CACERTS_ANCHORS);

        X509Certificate leaf = presented[0], top = presented[presented.length - 1];
        String anchorSubject = anchor == null ? "" : anchor.getSubjectX500Principal().getName();
        String anchorSpki = anchor == null ? "" : spki(anchor);
        boolean anchorInCacerts = anchor != null
                && (CACERTS_SUBJECTS.contains(anchorSubject) || CACERTS_SPKI.contains(anchorSpki));
        return new TlsEvidence(host, true, true, false, WINDOWS_AVAILABLE, cacertsOk, windowsOk,
                leaf.getSubjectX500Principal().getName(), leaf.getIssuerX500Principal().getName(),
                RootStore.org(leaf.getIssuerX500Principal().getName()), presented.length,
                top.getSubjectX500Principal().getName(), top.getIssuerX500Principal().getName(),
                leaf.getNotBefore().toInstant(), leaf.getNotAfter().toInstant(), protocol, cipher,
                anchorSubject, anchor == null ? "" : RootStore.org(anchorSubject), anchorSpki,
                anchor == null ? null : anchor.getNotBefore().toInstant(), anchorInCacerts);
    }

    // UNA PASADA VALIDANTE: HANDSHAKE CON VALIDACION DE LA FACTORIA DADA + VERIFICACION DE HOSTNAME (endpoint HTTPS)
    private static boolean validate(String host, SSLSocketFactory factory, long deadline, int connectTimeout, int handshakeTimeout,
                                    CloseableProbe owner) {
        if (factory == null) return false;
        Socket sock = new Socket();
        owner.socket = sock;
        SSLSocket ssl = null;
        try {
            InetAddress destination = DnsCheck.resolve(host, null, -1, remainingTimeout(connectTimeout, deadline));
            Diagnostics.Source source = Diagnostics.requireRoute(destination);
            if (owner.epoch != Diagnostics.selectionEpoch()) throw new IOException("La interfaz de pruebas cambió.");
            if (source.address() != null) sock.bind(new InetSocketAddress(source.address(), 0));
            sock.connect(new InetSocketAddress(destination, PORT), remainingTimeout(connectTimeout, deadline));
            sock.setSoTimeout(remainingTimeout(handshakeTimeout, deadline));
            ssl = (SSLSocket) factory.createSocket(sock, host, PORT, true);
            SSLParameters p = ssl.getSSLParameters();
            p.setServerNames(List.of(new SNIHostName(host)));
            // SIN ESTO NO HAY VERIFICACION DE HOSTNAME EN ABSOLUTO
            p.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(p);
            ssl.startHandshake();
            return true;
        } catch (IOException | IllegalArgumentException e) {
            LOGGER.debug(IT, "{} validate pass failed", host, e);
            return false;
        } finally {
            closeQuiet(ssl);
            closeQuiet(sock);
        }
    }

    // RECUPERA EL ANCLA REAL: CONSTRUYE EL CERTPATH (SIN LA RAIZ AUTOFIRMADA) Y VALIDA CONTRA LAS ANCLAS, SIN REVOCACION
    private static X509Certificate recoverAnchor(X509Certificate[] presented, Set<TrustAnchor> anchors) {
        if (anchors == null || anchors.isEmpty()) return null;
        try {
            List<X509Certificate> path = new ArrayList<>(List.of(presented));
            // CertPathValidator RECHAZA SI EL ANCLA (RAIZ AUTOFIRMADA) VIENE EN EL PROPIO PATH: SE QUITA LA COLA
            while (!path.isEmpty() && path.get(path.size() - 1).getSubjectX500Principal()
                    .equals(path.get(path.size() - 1).getIssuerX500Principal())) {
                path.remove(path.size() - 1);
            }
            if (path.isEmpty()) return null;
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            CertPath cp = cf.generateCertPath(path);
            PKIXParameters params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);   // POR DEFECTO ES TRUE Y COLGARIA EN CRL/OCSP: ESTO ES RECUPERAR ANCLA, NO AUDITAR REVOCACION
            CertPathValidator v = CertPathValidator.getInstance("PKIX");
            PKIXCertPathValidatorResult r = (PKIXCertPathValidatorResult) v.validate(cp, params);
            return r.getTrustAnchor().getTrustedCert();
        } catch (Exception e) {
            LOGGER.debug(IT, "anchor recovery failed", e);
            return null;
        }
    }

    private static String spki(X509Certificate c) {
        return spki(c.getPublicKey().getEncoded());
    }

    // SHA-256 DEL SubjectPublicKeyInfo (SPKI): CLAVE ESTABLE ANTE RENOMBRADOS DEL DN
    private static String spki(byte[] encoded) {
        try {
            return Hex.hex(MessageDigest.getInstance("SHA-256").digest(encoded)).toUpperCase(Locale.ROOT);
        } catch (Exception e) {
            return "";
        }
    }

    private static void closeQuiet(Socket s) {
        try {
            if (s != null) s.close();
        } catch (IOException ignored) {}
    }

    private static int remainingTimeout(int timeout, long deadline) throws SocketTimeoutException {
        long remaining = (deadline - System.nanoTime()) / 1_000_000L;
        if (remaining <= 0) throw new SocketTimeoutException("TLS round budget exhausted");
        return (int) Math.min(timeout, remaining);
    }

    private static final class CloseableProbe implements Callable<Chain> {
        private final String host;
        private final long epoch = Diagnostics.selectionEpoch();
        private final RootStore.Audit roots;
        private final long deadline;
        private final int connectTimeout, handshakeTimeout;
        private volatile Socket socket;

        private CloseableProbe(String host, RootStore.Audit roots, long deadline, int connectTimeout, int handshakeTimeout) {
            this.host = host;
            this.roots = roots;
            this.deadline = deadline;
            this.connectTimeout = connectTimeout;
            this.handshakeTimeout = handshakeTimeout;
        }

        @Override
        public Chain call() {
            return classify(probe(host, deadline, connectTimeout, handshakeTimeout, this), roots);
        }

        private void close() {
            closeQuiet(socket);
        }
    }
}
