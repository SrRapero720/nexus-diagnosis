package com.nexus.diagnosis.net;

import static com.nexus.diagnosis.config.Timing.*;

import com.nexus.diagnosis.config.Settings;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXCertPathValidatorResult;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import com.nexus.diagnosis.data.TlsChain;
import com.nexus.diagnosis.data.TlsEvidence;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import com.nexus.diagnosis.win.RootStore;

/**
 * Deteccion de interceptacion TLS contra las anclas de {@link Eyeballs}, sin privilegios. Por cada host,
 * en :443, hace tres handshakes: uno de captura (confia en todo) que registra la cadena presentada aunque las
 * validaciones rechacen, uno contra cacerts (bundle del JDK) y uno contra la tienda de Windows. Cruzando los
 * dos resultados de validacion con la auditoria de raices ({@link RootStore.Audit}) distingue una raiz de
 * interceptacion instalada localmente de un simple desfase de generacion entre cacerts y la tienda del sistema.
 */
public final class TlsInspect {
    private static final Marker IT = MarkerManager.getMarker(TlsInspect.class.getSimpleName());
    private static final int PORT = 443;
    // ANCLA RECIENTE: NotBefore < 2 ANIOS ES SENAL DE APOYO DE INTERCEPTACION (LAS CA PUBLICAS SON VIEJAS)
    private static final long RECENT_DAYS = 730;

    // CONTEXTOS CONSTRUIDOS UNA VEZ: CAPTURA (CONFIA EN TODO), cacerts (BUNDLE JDK) Y TIENDA DE WINDOWS
    private static final SSLSocketFactory CAPTURE_TLS;
    private static final SSLSocketFactory CACERTS_TLS;
    private static final SSLSocketFactory WINDOWS_TLS;
    private static final Set<TrustAnchor> WINDOWS_ANCHORS;
    // BASELINE PUBLICO PARA EL ORACULO 4a: SUJETOS Y SPKI DE LAS ANCLAS DE cacerts
    private static final Set<String> CACERTS_SUBJECTS = new HashSet<>();
    private static final Set<String> CACERTS_SPKI = new HashSet<>();
    private static final boolean WINDOWS_AVAILABLE;

    static {
        SSLSocketFactory capture = null, cacerts = null, windows = null;
        Set<TrustAnchor> winAnchors = Set.of();
        boolean winAvail = false;
        try {
            // CAPTURA: TrustManager QUE ACEPTA TODO, SOLO PARA LEER LA CADENA Y EL PROTOCOLO/CIFRADO NEGOCIADOS
            SSLContext cap = SSLContext.getInstance("TLS");
            cap.init(null, new TrustManager[]{trustAll()}, null);
            capture = cap.getSocketFactory();
            // cacerts: BUNDLE POR DEFECTO DEL JDK (VALIDACION REAL)
            SSLContext ca = SSLContext.getInstance("TLS");
            ca.init(null, defaultTrust(), null);
            cacerts = ca.getSocketFactory();
            // BASELINE DE cacerts PARA EL ORACULO 4a
            for (TrustManager tm: defaultTrust()) {
                if (tm instanceof X509TrustManager x) {
                    for (X509Certificate c: x.getAcceptedIssuers()) {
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
            winAnchors = anchorsOf(win);
            winAvail = true;
            LOGGER.info(IT, "TLS inspect ready (cacerts baseline={}, Windows-ROOT anchors={})", CACERTS_SPKI.size(), winAnchors.size());
        } catch (Exception e) {
            LOGGER.warn(IT, "TLS inspect init degraded (Windows-ROOT unavailable?): {}", e.toString());
        }
        CAPTURE_TLS = capture;
        CACERTS_TLS = cacerts;
        WINDOWS_TLS = windows;
        WINDOWS_ANCHORS = winAnchors;
        WINDOWS_AVAILABLE = winAvail;
    }

    private TlsInspect() {}

    /** Estado de interceptacion por host, evaluado en el orden del clasificador. */
    public enum State { CLEAN, ANCHOR_GAP, DISTRUSTED_BY_WINDOWS, INTERCEPTED, UNTRUSTED_INTERCEPTOR, UNREACHABLE }

    /** Veredicto global: peor estado por precedencia, con los hosts que lo determinaron y los conteos. */
    public record Verdict(List<TlsChain> chains, State overall, List<String> flaggedHosts) {
        public long count(State s) {
            return chains.stream().filter(c -> c.state() == s).count();
        }
    }

    /** Indica si las tres pruebas TLS estan disponibles (la de Windows exige el proveedor SunMSCAPI). */
    public static boolean available() {
        return CAPTURE_TLS != null && CACERTS_TLS != null;
    }

    /**
     * Inspecciona las anclas en paralelo (una por hilo del pool de barrido) y agrega el veredicto. La auditoria
     * de raices se pasa como parametro: T2 corre antes y alimenta el oraculo de origen de las raices.
     */
    public static Verdict inspect(RootStore.Audit roots) {
        String[] hosts = Eyeballs.ANCHORS;
        Settings settings = Settings.get();
        long deadline = System.nanoTime() + settings.millis(TLS_BUDGET) * 1_000_000L;
        int connectTimeout = settings.timing(TLS_CONNECT_TIMEOUT);
        int handshakeTimeout = settings.timing(TLS_HANDSHAKE_TIMEOUT);
        // UN HOST CON DNS/TLS COLGADO NO RETIENE LOS HILOS COMPARTIDOS DE LOS DEMAS MONITORES.
        ExecutorService probes = Executors.newFixedThreadPool(hosts.length, ThreadTool.daemon("nexus-tls"));
        List<Future<TlsChain>> futs = new ArrayList<>(hosts.length);
        List<CloseableProbe> tasks = new ArrayList<>(hosts.length);
        for (String host: hosts) {
            CloseableProbe task = new CloseableProbe(host, roots, deadline, connectTimeout, handshakeTimeout);
            tasks.add(task);
            futs.add(probes.submit(task));
        }

        List<TlsChain> chains = new ArrayList<>(hosts.length);
        for (int i = 0; i < hosts.length; i++) {
            try {
                long ms = Math.max(0, (deadline - System.nanoTime()) / 1_000_000);
                chains.add(futs.get(i).get(ms, TimeUnit.MILLISECONDS));
            } catch (TimeoutException | ExecutionException e) {
                futs.get(i).cancel(true);
                tasks.get(i).close();
                chains.add(new TlsChain(hosts[i], State.UNREACHABLE, "tiempo de espera de la sonda agotado", "", "", "", 0, "", "",
                        null, null, "", "", ""));
            } catch (InterruptedException e) {
                futs.get(i).cancel(true);
                tasks.get(i).close();
                Thread.currentThread().interrupt();
                chains.add(new TlsChain(hosts[i], State.UNREACHABLE, "sonda interrumpida", "", "", "", 0, "", "",
                        null, null, "", "", ""));
            }
        }
        for (CloseableProbe task: tasks) task.close();
        probes.shutdownNow();
        return verdict(chains);
    }

    // ===================== CLASIFICADOR PURO =====================

    // DECISION PURA A PARTIR DE LA EVIDENCIA Y LA AUDITORIA; AISLADA PARA PROBARLA CON CADENAS SINTETICAS
    static TlsChain classify(TlsEvidence e, RootStore.Audit roots) {
        State state;
        String detail;
        // 1) LA CAPTURA FALLA: INALCANZABLE. SE DISTINGUE TCP CAIDO DE HANDSHAKE ABORTADO (FIRMA DE BLOQUEO)
        if (!e.tcpConnected() || !e.captureHandshake()) {
            state = State.UNREACHABLE;
            detail = !e.tcpConnected() ? "Conexión TCP rechazada o agotada en :443"
                    : "TCP conectado, pero se interrumpió la negociación TLS (RST/protocolo) — indicio de bloqueo o inyección";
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
            detail = "cacerts confía, pero el almacén de Windows rechaza — ancla: " + anchorName(e);
        } else if (e.windowsOk()) {
            // WINDOWS OK + cacerts FALLA: SE DISCRIMINA CON ORACULOS REALES SOBRE EL ANCLA RECUPERADA
            if (e.anchorInCacerts()) {
                // 4a) MISMA CA, DISTINTA GENERACION DE RAIZ: cacerts DESACTUALIZADO, NUNCA INTERCEPTACION
                state = State.ANCHOR_GAP;
                detail = "cacerts desactualizado: el ancla coincide con una CA pública por sujeto/SPKI — " + anchorName(e);
            } else {
                List<String> fired = new ArrayList<>();
                if (RootStore.matchesInspector(e.anchorSubject()) || RootStore.matchesInspector(e.anchorOrg())) fired.add("nombre de fabricante");
                if (roots != null && roots.userInstalledSpki(e.anchorSpki())) fired.add("raíz instalada por el usuario");
                if (e.anchorNotBefore() != null && e.anchorNotBefore().isAfter(Instant.now().minus(Duration.ofDays(RECENT_DAYS)))) fired.add("NotBefore reciente");
                if (!fired.isEmpty()) {
                    // 4b) ANCLA NO PUBLICA CON SENAL DE INTERCEPTACION: SE INFORMA CON EL ANCLA Y LOS CRITERIOS
                    state = State.INTERCEPTED;
                    detail = "interceptación local — ancla: " + anchorName(e) + " [" + String.join(", ", fired) + "]";
                } else {
                    // 4c) NI PUBLICA NI CON SENAL CLARA: NO SE ADIVINA, EL AUDITOR LA LISTA APARTE
                    state = State.ANCHOR_GAP;
                    detail = "inconcluso: ancla exclusiva de Windows sin coincidencia pública ni indicio de fabricante — " + anchorName(e);
                }
            }
        } else {
            // 5) AMBAS VALIDACIONES FALLAN CON CAPTURA OK: INTERCEPTOR CUYA RAIZ NI SIQUIERA ESTA EN WINDOWS, O MITM
            state = State.UNTRUSTED_INTERCEPTOR;
            detail = "cadena rechazada por cacerts y Windows — emisor capturado: " + e.leafIssuer();
        }
        return new TlsChain(e.host(), state, detail, e.leafSubject(), e.leafIssuer(), e.leafIssuerOrg(),
                e.chainLen(), e.topSubject(), e.topIssuer(), e.notBefore(), e.notAfter(),
                e.protocol(), e.cipher(), anchorName(e));
    }

    // AGREGA EL VEREDICTO GLOBAL: PEOR ESTADO POR PRECEDENCIA; UNREACHABLE SOLO CUENTA SI TODOS LO SON
    static Verdict verdict(List<TlsChain> chains) {
        boolean allUnreachable = true;
        State worst = State.CLEAN;
        for (TlsChain c: chains) {
            if (c.state() != State.UNREACHABLE) allUnreachable = false;
            if (c.state() != State.UNREACHABLE && rank(c.state()) > rank(worst)) worst = c.state();
        }
        State overall = allUnreachable ? State.UNREACHABLE : worst;
        List<String> flagged = new ArrayList<>();
        for (TlsChain c: chains) if (c.state() == overall && overall != State.CLEAN) flagged.add(c.host());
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
            sock.connect(new InetSocketAddress(host, PORT), remainingTimeout(connectTimeout, deadline));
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
                presented = toX509(s.getPeerCertificates());
                captureHs = true;
            } catch (IOException hs) {
                // TCP ABRIO PERO EL HANDSHAKE MURIO: FIRMA DE BLOQUEO/INYECCION, NO UN PROBLEMA DE CERTIFICADO
                killed = true;
                LOGGER.debug(IT, "{} capture handshake killed: {}", host, hs.toString());
            } finally {
                closeQuiet(ssl);
            }
        } catch (IOException e) {
            LOGGER.debug(IT, "{} TCP connect failed: {}", host, e.toString());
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
        if (anchor == null && cacertsOk) anchor = recoverAnchor(presented, cacertsAnchors());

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
            sock.connect(new InetSocketAddress(host, PORT), remainingTimeout(connectTimeout, deadline));
            sock.setSoTimeout(remainingTimeout(handshakeTimeout, deadline));
            ssl = (SSLSocket) factory.createSocket(sock, host, PORT, true);
            SSLParameters p = ssl.getSSLParameters();
            p.setServerNames(List.of(new SNIHostName(host)));
            // SIN ESTO NO HAY VERIFICACION DE HOSTNAME EN ABSOLUTO
            p.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(p);
            ssl.startHandshake();
            return true;
        } catch (IOException e) {
            LOGGER.debug(IT, "{} validate pass failed: {}", host, e.toString());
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
            LOGGER.debug(IT, "anchor recovery failed: {}", e.toString());
            return null;
        }
    }

    // ===================== HELPERS DE CONFIANZA =====================

    private static Set<TrustAnchor> cacertsAnchors() {
        Set<TrustAnchor> anchors = new HashSet<>();
        for (TrustManager tm: defaultTrust()) {
            if (tm instanceof X509TrustManager x) {
                for (X509Certificate c: x.getAcceptedIssuers()) anchors.add(new TrustAnchor(c, null));
            }
        }
        return anchors;
    }

    private static Set<TrustAnchor> anchorsOf(KeyStore ks) throws Exception {
        Set<TrustAnchor> anchors = new HashSet<>();
        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String a = aliases.nextElement();
            if (ks.isCertificateEntry(a) && ks.getCertificate(a) instanceof X509Certificate x) {
                anchors.add(new TrustAnchor(x, null));
            }
        }
        return anchors;
    }

    private static TrustManager[] defaultTrust() {
        try {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
            tmf.init((KeyStore) null);
            return tmf.getTrustManagers();
        } catch (Exception e) {
            throw new IllegalStateException("default trust managers unavailable", e);
        }
    }

    // TrustManager QUE ACEPTA CUALQUIER CADENA: SOLO PARA LA PASADA DE CAPTURA, NUNCA PARA DECIDIR CONFIANZA
    private static X509TrustManager trustAll() {
        return new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] chain, String authType) {}

            public void checkServerTrusted(X509Certificate[] chain, String authType) {}

            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
    }

    private static String spki(X509Certificate c) {
        return spki(c.getPublicKey().getEncoded());
    }

    // SHA-256 DEL SubjectPublicKeyInfo (SPKI): CLAVE ESTABLE ANTE RENOMBRADOS DEL DN
    private static String spki(byte[] encoded) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(encoded);
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte x: d) {
                sb.append(Character.forDigit((x >> 4) & 0xF, 16));
                sb.append(Character.forDigit(x & 0xF, 16));
            }
            return sb.toString().toUpperCase();
        } catch (Exception e) {
            return "";
        }
    }

    private static X509Certificate[] toX509(Certificate[] certs) {
        List<X509Certificate> out = new ArrayList<>(certs.length);
        for (Certificate c: certs) if (c instanceof X509Certificate x) out.add(x);
        return out.toArray(new X509Certificate[0]);
    }

    private static void closeQuiet(Socket s) {
        try {
            if (s != null) s.close();
        } catch (IOException ignored) {}
    }

    private static int remainingTimeout(int timeout, long deadline) throws java.net.SocketTimeoutException {
        long remaining = (deadline - System.nanoTime()) / 1_000_000L;
        if (remaining <= 0) throw new java.net.SocketTimeoutException("TLS round budget exhausted");
        return (int) Math.min(timeout, remaining);
    }

    private static final class CloseableProbe implements java.util.concurrent.Callable<TlsChain> {
        private final String host;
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

        @Override public TlsChain call() {
            return classify(probe(host, deadline, connectTimeout, handshakeTimeout, this), roots);
        }

        private void close() { closeQuiet(socket); }
    }
}
