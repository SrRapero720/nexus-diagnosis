package com.nexus.diagnosis.net;

import java.io.ByteArrayInputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import static com.nexus.diagnosis.NexusDiagnosis.LOGGER;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/**
 * Auditoria del almacen de certificados raiz (§5) via crypt32, sin privilegios de administrador. Enumera las
 * tiendas ROOT de LocalMachine y CurrentUser POR SEPARADO (nunca la vista fusionada), parsea cada certificado
 * con JCA y saca sujeto, emisor, huella SHA-1, ventana de validez, si es autofirmado y de que tienda vino.
 * El diff contra el baseline publico de cacerts marca las raices ajenas, que por si solas no son alarma: son
 * sospechosas las de fabricante de inspeccion TLS u origen de usuario, o las recientes con validez desmedida.
 */
@SuppressWarnings("restricted")
public final class RootStore {
    private static final Marker IT = MarkerManager.getMarker(RootStore.class.getSimpleName());

    // CERT_STORE_PROV_SYSTEM_W = (LPCSTR)10; LA UBICACION VA EN EL WORD ALTO DE dwFlags (EXCLUSIVAS, NUNCA OR)
    private static final long PROV_SYSTEM_W = 10;
    private static final int CERT_SYSTEM_STORE_CURRENT_USER = 1 << 16, CERT_SYSTEM_STORE_LOCAL_MACHINE = 2 << 16;
    private static final int CERT_STORE_READONLY_FLAG = 0x00008000;
    // CERT_CONTEXT x64 (40): dwCertEncodingType@0, pbCertEncoded@8, cbCertEncoded@16, pCertInfo@24, hCertStore@32
    private static final long CERT_CONTEXT_SIZE = 40, OFF_PB_ENCODED = 8, OFF_CB_ENCODED = 16;
    private static final int MAX_CERT = 1 << 16;
    // SENALES DEBILES: LAS CA PUBLICAS DURAN 20-25 ANIOS, ASI QUE EL SPAN SOLO ES ANOMALO PASADOS LOS 30
    private static final Duration RECENT = Duration.ofDays(730), LONG_SPAN = Duration.ofDays(365 * 30);

    // FABRICANTES DE INSPECCION TLS (§5): SENAL DE APOYO, NUNCA BASE UNICA. INCLUYE HERRAMIENTAS DE MITM LOCAL
    static final String[] TLS_INSPECTORS = {"Fortinet", "Zscaler", "Blue Coat", "BlueCoat", "Kaspersky", "ESET",
            "Avast", "AVG", "Bitdefender", "Netskope", "Palo Alto", "PaloAlto", "Sophos", "McAfee", "Umbrella",
            "Fiddler", "Charles", "mitmproxy", "DO_NOT_TRUST", "Cisco"};

    // DESCRIPTORES FFM PUROS — SEPARADOS PARA QUE ForeignFeature LOS LEA SIN DISPARAR CARGA DE DLL
    public static final class Desc {
        public static final FunctionDescriptor OPEN_STORE = FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS);
        public static final FunctionDescriptor ENUM_CERTS = FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS);
        public static final FunctionDescriptor CLOSE_STORE = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT);
        private Desc() {}
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final MethodHandle OPEN_STORE, ENUM_CERTS, CLOSE_STORE;

    static {
        MethodHandle open = null, en9 = null, close = null;
        try {
            SymbolLookup c32 = SymbolLookup.libraryLookup("crypt32.dll", Arena.global());
            open = LINKER.downcallHandle(c32.findOrThrow("CertOpenStore"), Desc.OPEN_STORE);
            en9 = LINKER.downcallHandle(c32.findOrThrow("CertEnumCertificatesInStore"), Desc.ENUM_CERTS);
            close = LINKER.downcallHandle(c32.findOrThrow("CertCloseStore"), Desc.CLOSE_STORE);
            LOGGER.info(IT, "Native root store bound (crypt32 CertOpenStore/CertEnumCertificatesInStore)");
        } catch (Throwable t) {
            LOGGER.warn(IT, "Native root store unavailable: {}", t.toString());
        }
        OPEN_STORE = open;
        ENUM_CERTS = en9;
        CLOSE_STORE = close;
    }

    private RootStore() {}

    /**
     * Un certificado raiz de una tienda: tienda de origen, sujeto y emisor (DN), huella SHA-1, ventana de
     * validez, si es autofirmado y el hash SHA-256 de su clave publica (SPKI, clave estable ante renombrados).
     */
    public record RootCert(String store, String subject, String issuer, String thumbprint, Instant notBefore,
                           Instant notAfter, boolean selfSigned, String spki) {
        public boolean expired() {
            return Instant.now().isAfter(notAfter);
        }

        public String subjectCn() {
            String cn = cn(subject);
            return cn.isBlank() ? subject : cn;
        }
    }

    /**
     * Resultado de la auditoria: totales por tienda, la lista unica de raices, las instaladas por el usuario,
     * las que quedan fuera del baseline publico de cacerts, el subconjunto sospechoso y las raices caducadas.
     */
    public record Audit(int lmTotal, int cuTotal, List<RootCert> all, List<RootCert> userInstalled,
                        List<RootCert> outsideBaseline, List<RootCert> suspicious, int expired) {
        // ¿HAY UNA RAIZ INSTALADA POR EL USUARIO CON ESTE SPKI? SENAL DE INTERCEPTACION QUE CONSUME T1
        public boolean userInstalledSpki(String spkiHash) {
            for (RootCert c: userInstalled) if (c.spki().equals(spkiHash)) return true;
            return false;
        }
    }

    /** Indica si el binding contra crypt32 quedo enlazado y la enumeracion es invocable. */
    public static boolean available() {
        return OPEN_STORE != null && ENUM_CERTS != null;
    }

    // AUDITA AMBAS TIENDAS: ENUMERA LM Y CU POR SEPARADO, DEDUPLICA POR HUELLA Y CLASIFICA CONTRA cacerts
    public static Audit audit() {
        List<RootCert> lm = enumerate(CERT_SYSTEM_STORE_LOCAL_MACHINE, "LocalMachine");
        List<RootCert> cu = enumerate(CERT_SYSTEM_STORE_CURRENT_USER, "CurrentUser");

        // USER-INSTALLED = PRESENTE EN CU Y AUSENTE EN LM (LA VISTA CU HEREDA LA DE MAQUINA, ASI NO SE DUPLICA)
        Set<String> lmThumbs = new HashSet<>();
        for (RootCert c: lm) lmThumbs.add(c.thumbprint());
        List<RootCert> userInstalled = new ArrayList<>();
        for (RootCert c: cu) if (!lmThumbs.contains(c.thumbprint())) userInstalled.add(c);

        // CONJUNTO UNICO POR HUELLA: LM PRIMERO (SU ORIGEN GANA), LUEGO LAS EXCLUSIVAS DE CU
        Map<String, RootCert> unique = new LinkedHashMap<>();
        for (RootCert c: lm) unique.putIfAbsent(c.thumbprint(), c);
        for (RootCert c: cu) unique.putIfAbsent(c.thumbprint(), c);
        List<RootCert> all = new ArrayList<>(unique.values());

        Set<String> baseline = cacertsKeys();
        List<RootCert> outside = new ArrayList<>();
        List<RootCert> suspicious = new ArrayList<>();
        int expired = 0;
        for (RootCert c: all) {
            if (c.expired()) expired++;
            // BASELINE-DIFF: RAIZ AUTOFIRMADA CUYA HUELLA Y SPKI NO ESTAN EN cacerts (NO ES ALARMA POR SI SOLA)
            if (c.selfSigned() && !baseline.contains(c.thumbprint()) && !baseline.contains(c.spki())) {
                outside.add(c);
                if (suspiciousSignal(c, userInstalled)) suspicious.add(c);
            }
        }
        LOGGER.info(IT, "Root store audit: LM={} CU={} userInstalled={} outsideBaseline={} suspicious={} expired={}",
                lm.size(), cu.size(), userInstalled.size(), outside.size(), suspicious.size(), expired);
        return new Audit(lm.size(), cu.size(), all, userInstalled, outside, suspicious, expired);
    }

    // ===================== HELPERS NATIVOS =====================

    // ENUMERA UNA TIENDA ROOT DE UNA UBICACION: ABRE, RECORRE CONTEXTOS (SIN LIBERARLOS), PARSEA Y CIERRA
    private static List<RootCert> enumerate(int locationFlag, String storeName) {
        List<RootCert> out = new ArrayList<>();
        if (OPEN_STORE == null) return out;
        try (Arena ar = Arena.ofConfined()) {
            MemorySegment store;
            try {
                store = (MemorySegment) OPEN_STORE.invokeExact(MemorySegment.ofAddress(PROV_SYSTEM_W), 0,
                        MemorySegment.NULL, locationFlag | CERT_STORE_READONLY_FLAG, rootName(ar));
            } catch (Throwable t) {
                throw new IllegalStateException("CertOpenStore failed", t);
            }
            if (store.address() == 0) {
                LOGGER.warn(IT, "CertOpenStore({}) returned NULL", storeName);
                return out;
            }
            try {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
                MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
                MemorySegment prev = MemorySegment.NULL;
                while (true) {
                    MemorySegment ctx;
                    try {
                        ctx = (MemorySegment) ENUM_CERTS.invokeExact(store, prev);
                    } catch (Throwable t) {
                        throw new IllegalStateException("CertEnumCertificatesInStore failed", t);
                    }
                    if (ctx.address() == 0) break;   // FIN DE LA TIENDA; EL ULTIMO CONTEXTO YA LO LIBERO ESTA LLAMADA
                    RootCert rc = parse(ctx, storeName, cf, sha1, sha256);
                    if (rc != null) out.add(rc);
                    prev = ctx;   // LA SIGUIENTE LLAMADA LIBERA ESTE CONTEXTO; NUNCA SE LIBERA A MANO
                }
            } catch (RuntimeException | java.security.GeneralSecurityException e) {
                LOGGER.warn(IT, "enumerate({}) failed", storeName, e);
            } finally {
                closeStore(store);
            }
        }
        return out;
    }

    // PARSEA UN CERT_CONTEXT: COPIA pbCertEncoded/cbCertEncoded Y CONSTRUYE EL X509 CON JCA; null SI NO PARSEA
    private static RootCert parse(MemorySegment ctx, String storeName, CertificateFactory cf,
                                  MessageDigest sha1, MessageDigest sha256) {
        MemorySegment c = ctx.reinterpret(CERT_CONTEXT_SIZE);
        int cb = c.get(JAVA_INT, OFF_CB_ENCODED);
        if (cb <= 0 || cb > MAX_CERT) return null;
        MemorySegment pb = c.get(ADDRESS, OFF_PB_ENCODED);
        if (pb.address() == 0) return null;
        byte[] der = new byte[cb];
        MemorySegment.copy(pb.reinterpret(cb), JAVA_BYTE, 0, der, 0, cb);
        try {
            X509Certificate x = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
            String subject = x.getSubjectX500Principal().getName();
            String issuer = x.getIssuerX500Principal().getName();
            boolean selfSigned = x.getSubjectX500Principal().equals(x.getIssuerX500Principal());
            String thumb = hex(sha1.digest(der));
            sha1.reset();
            String spki = hex(sha256.digest(x.getPublicKey().getEncoded()));
            sha256.reset();
            return new RootCert(storeName, subject, issuer, thumb, x.getNotBefore().toInstant(),
                    x.getNotAfter().toInstant(), selfSigned, spki);
        } catch (Exception e) {
            LOGGER.debug(IT, "cert parse failed in {}", storeName, e);
            return null;
        }
    }

    // ===================== BASELINE Y CLASIFICACION =====================

    // BASELINE PUBLICO: HUELLAS SHA-1 Y SPKI DE LAS ANCLAS POR DEFECTO DE cacerts (TrustManager PKIX)
    private static Set<String> cacertsKeys() {
        Set<String> keys = new HashSet<>();
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
            tmf.init((KeyStore) null);
            for (TrustManager tm: tmf.getTrustManagers()) {
                if (tm instanceof X509TrustManager x) {
                    for (X509Certificate c: x.getAcceptedIssuers()) {
                        keys.add(hex(sha1.digest(c.getEncoded())));
                        sha1.reset();
                        keys.add(hex(sha256.digest(c.getPublicKey().getEncoded())));
                        sha256.reset();
                    }
                }
            }
        } catch (Exception e) {
            LOGGER.warn(IT, "cacerts baseline unavailable: {}", e.toString());
        }
        return keys;
    }

    // SENAL DE APOYO QUE ELEVA UNA RAIZ FUERA-DE-BASELINE A SOSPECHOSA (RESUELVE EL ORIGEN Y DELEGA EN LA REGLA PURA)
    private static boolean suspiciousSignal(RootCert c, List<RootCert> userInstalled) {
        boolean ui = false;
        for (RootCert u: userInstalled) if (u.thumbprint().equals(c.thumbprint())) {
            ui = true;
            break;
        }
        return suspicious(c.subject(), c.issuer(), c.notBefore(), c.notAfter(), ui);
    }

    // REGLA PURA: FUERTES (FABRICANTE, ORIGEN DE USUARIO) BASTAN SOLAS; LAS DEBILES SOLO CUENTAN JUNTAS
    static boolean suspicious(String subject, String issuer, Instant notBefore, Instant notAfter, boolean userInstalled) {
        if (matchesInspector(subject) || matchesInspector(issuer)) return true;
        if (userInstalled) return true;
        boolean recent = notBefore != null && notBefore.isAfter(Instant.now().minus(RECENT));
        boolean longSpan = notBefore != null && notAfter != null
                && Duration.between(notBefore, notAfter).compareTo(LONG_SPAN) > 0;
        return recent && longSpan;
    }

    // ¿EL TEXTO (DN) CONTIENE EL NOMBRE DE UN FABRICANTE DE INSPECCION TLS?
    static boolean matchesInspector(String text) {
        if (text == null) return false;
        String low = text.toLowerCase();
        for (String v: TLS_INSPECTORS) if (low.contains(v.toLowerCase())) return true;
        return false;
    }

    // EXTRAE EL VALOR DE UN ATRIBUTO (CN, O) DE UN DN RFC2253, DESESCAPANDO \ Y CORTANDO EN COMA/PLUS
    static String cn(String dn) {
        return attr(dn, "CN");
    }

    static String org(String dn) {
        return attr(dn, "O");
    }

    private static String attr(String dn, String key) {
        if (dn == null) return "";
        List<String> parts = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i < dn.length(); i++) {
            char ch = dn.charAt(i);
            if (ch == '\\' && i + 1 < dn.length()) {
                cur.append(dn.charAt(++i));
                continue;
            }
            if (ch == ',' || ch == '+') {
                parts.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(ch);
            }
        }
        parts.add(cur.toString());
        for (String p: parts) {
            String t = p.trim();
            int eq = t.indexOf('=');
            if (eq > 0 && t.substring(0, eq).trim().equalsIgnoreCase(key)) return t.substring(eq + 1).trim();
        }
        return "";
    }

    // L"ROOT" NATIVO PARA pvPara DE CertOpenStore (EL PROVEEDOR ES _W, ASI QUE EL NOMBRE ES WIDE)
    private static MemorySegment rootName(Arena ar) {
        String s = "ROOT";
        MemorySegment seg = ar.allocate((s.length() + 1L) * 2);
        for (int i = 0; i < s.length(); i++) seg.set(JAVA_SHORT, (long) i * 2, (short) s.charAt(i));
        seg.set(JAVA_SHORT, (long) s.length() * 2, (short) 0);
        return seg;
    }

    private static void closeStore(MemorySegment store) {
        try {
            int ignored = (int) CLOSE_STORE.invokeExact(store, 0);
        } catch (Throwable t) {
            LOGGER.debug(IT, "CertCloseStore failed", t);
        }
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x: b) {
            sb.append(Character.forDigit((x >> 4) & 0xF, 16));
            sb.append(Character.forDigit(x & 0xF, 16));
        }
        return sb.toString().toUpperCase();
    }
}
