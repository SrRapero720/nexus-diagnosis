package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.support.Threads;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

@Timeout(10)
class HttpTransportTest {
    @Test
    void decodesChunksExtensionsTrailersAndAnInterimResponse() throws Exception {
        String response = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"
                + "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "2;name=value\r\nOK\r\n3\r\n123\r\n0\r\nX-Trailer: value\r\n\r\n";
        assertEquals("OK123", response(response));
    }

    @Test
    void handlesConnectionDelimitedAndEmptyBodies() throws Exception {
        assertEquals("EOF", response("HTTP/1.0 200 OK\r\n\r\nEOF"));
        assertEquals("", response("HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n"));
        assertEquals("", response("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "Content-Length: -1\r\n\r\n",
            "Content-Length: 2\r\nContent-Length: 3\r\n\r\nABC",
            "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "Content-Length: 4\r\n\r\nABC",
            "Transfer-Encoding: chunked\r\n\r\n4\r\nABC",
            "Transfer-Encoding: chunked\r\n\r\n+1\r\nA\r\n0\r\n\r\n",
            "Transfer-Encoding: gzip\r\n\r\n",
            "Content-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"
    })
    void rejectsAmbiguousTruncatedOrUnsupportedFraming(String fields) {
        assertThrows(IOException.class, () -> response("HTTP/1.1 200 OK\r\n" + fields));
    }

    @Test
    void capsHeadersAndSmallResponseBodies() {
        assertThrows(IOException.class, () -> response("HTTP/1.1 200 OK\r\nX-Large: " + "a".repeat(65536) + "\r\n\r\n"));
        int size = 2 * 1024 * 1024 + 1;
        assertThrows(IOException.class, () -> response("HTTP/1.1 200 OK\r\nContent-Length: " + size + "\r\n\r\n" + "x".repeat(size)));
    }

    @Test
    void totalDeadlineStopsAServerThatKeepsTricklingBytes() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            Thread worker = Threads.factory("http-trickle-test").newThread(() -> {
                try (Socket peer = server.accept()) {
                    readHeaders(peer);
                    peer.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    for (int i = 0; i < 50; i++) {
                        peer.getOutputStream().write('x');
                        peer.getOutputStream().flush();
                        Thread.sleep(40);
                    }
                } catch (Exception ignored) {}
            });
            worker.start();
            long start = System.nanoTime();
            assertThrows(HttpTimeoutException.class, () -> Http.text(Http.request("http://127.0.0.1:" + server.getLocalPort())
                    .timeout(Duration.ofMillis(150)).GET().build()));
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 700);
            worker.join(1000);
        }
    }

    @Test
    void closingOnlyTheBodyClosesThePeerImmediately() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            CountDownLatch disconnected = new CountDownLatch(1);
            Thread worker = Threads.factory("http-close-test").newThread(() -> {
                try (Socket peer = server.accept()) {
                    readHeaders(peer);
                    peer.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    peer.getOutputStream().flush();
                    if (peer.getInputStream().read() < 0) disconnected.countDown();
                } catch (IOException ignored) {}
            });
            worker.start();
            try (Http.Exchange exchange = Http.open(Http.request("http://127.0.0.1:" + server.getLocalPort()).GET().build())) {
                exchange.body().close();
                assertTrue(disconnected.await(1, TimeUnit.SECONDS));
            }
        }
    }

    @Test
    void tlsValidatesTheHostnameEvenWhenTheCertificateIsTrusted() throws Exception {
        SSLContext previous = SSLContext.getDefault();
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (var input = getClass().getResourceAsStream("/http-localhost.p12")) {
            store.load(input, "nexus-test".toCharArray());
        }
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, "nexus-test".toCharArray());
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), trust.getTrustManagers(), null);
        SSLContext.setDefault(context);
        try (SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0)) {
            Thread worker = Threads.factory("http-tls-test").newThread(() -> {
                for (int i = 0; i < 2; i++) {
                    try (Socket peer = server.accept()) {
                        readHeaders(peer);
                        peer.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".getBytes(StandardCharsets.US_ASCII));
                    } catch (IOException ignored) {}
                }
            });
            worker.start();
            assertEquals("OK", Http.text(Http.request("https://localhost:" + server.getLocalPort()).GET().build()).body());
            assertThrows(SSLHandshakeException.class,
                    () -> Http.text(Http.request("https://127.0.0.1:" + server.getLocalPort()).GET().build()));
            worker.join(1000);
        } finally { SSLContext.setDefault(previous); }
    }

    private static String response(String wire) throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            Thread worker = Threads.factory("http-framing-test").newThread(() -> {
                try (Socket peer = server.accept()) {
                    readHeaders(peer);
                    peer.getOutputStream().write(wire.getBytes(StandardCharsets.ISO_8859_1));
                } catch (IOException ignored) {}
            });
            worker.start();
            try {
                return Http.text(Http.request("http://127.0.0.1:" + server.getLocalPort()).GET().build()).body();
            } finally { worker.join(1000); }
        }
    }

    private static void readHeaders(Socket peer) throws IOException {
        peer.setSoTimeout(2000);
        BufferedReader reader = new BufferedReader(new InputStreamReader(peer.getInputStream(), StandardCharsets.US_ASCII));
        String line;
        while ((line = reader.readLine()) != null && !line.isEmpty()) {}
    }
}
