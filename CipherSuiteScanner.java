/*
 * Copyright 2026 Checkmarx
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Checks which TLS protocol versions and cipher suites a server accepts.
 *
 * <p>For every protocol version and every cipher suite known to the local JDK,
 * a separate handshake is attempted with exactly that one protocol and cipher
 * enabled. If the handshake succeeds, the server supports the combination.
 *
 * <p>Usage:
 * <pre>
 *   java CipherSuiteScanner.java [options] host [port]
 *   java CipherSuiteScanner.java [options] host:port
 * </pre>
 *
 * Requires JDK 21 (virtual threads, records, AutoCloseable ExecutorService).
 */
public final class CipherSuiteScanner {

    private static final List<String> PROTOCOLS =
            List.of("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3");

    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");

    enum Strength { STRONG, WEAK, INSECURE }

    record Options(String host, int port, int timeoutMs, int threads,
                   boolean legacy, boolean verbose) {}

    record Probe(String protocol, String cipher, boolean accepted, String detail) {}

    record Negotiated(String protocol, String cipher) {}

    public static void main(String[] args) {
        Options opt;
        try {
            opt = parseArgs(args);
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            System.err.println();
            printUsage();
            System.exit(2);
            return;
        }

        try {
            System.exit(run(opt));
        } catch (Exception e) {
            System.err.println("Error: " + describe(e));
            System.exit(1);
        }
    }

    private static int run(Options opt) throws Exception {
        if (opt.legacy()) {
            // Must be set before the JSSE provider initialises, i.e. before
            // the first SSLContext is created.
            Security.setProperty("jdk.tls.disabledAlgorithms", "");
            Security.setProperty("jdk.certpath.disabledAlgorithms", "");
        }

        checkReachable(opt);

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[]{new TrustAllManager()}, new SecureRandom());
        SSLSocketFactory factory = ctx.getSocketFactory();

        SSLParameters supported = ctx.getSupportedSSLParameters();
        Set<String> clientProtocols = Set.of(supported.getProtocols());
        Set<String> disabled = disabledAlgorithms();
        List<String> clientCiphers = Arrays.stream(supported.getCipherSuites())
                .filter(c -> !c.contains("SCSV"))
                .toList();

        System.out.printf("Scanning %s:%d%n", opt.host(), opt.port());
        System.out.printf("Client: Java %s, %d cipher suites, timeout %d ms, %d parallel connections%s%n%n",
                Runtime.version(), clientCiphers.size(), opt.timeoutMs(), opt.threads(),
                opt.legacy() ? ", legacy algorithms enabled" : "");

        // Build the list of (protocol, cipher) combinations to test.
        record Job(String protocol, String cipher) {}
        List<Job> jobs = new ArrayList<>();
        Map<String, String> skipped = new LinkedHashMap<>();
        for (String protocol : PROTOCOLS) {
            if (!clientProtocols.contains(protocol)) {
                skipped.put(protocol, "not supported by this JDK");
                continue;
            }
            if (disabled.contains(protocol)) {
                skipped.put(protocol, "disabled by jdk.tls.disabledAlgorithms (use --legacy to test)");
                continue;
            }
            boolean tls13 = protocol.equals("TLSv1.3");
            for (String cipher : clientCiphers) {
                // TLS 1.3 suites only work with TLS 1.3 and vice versa.
                if (isTls13Suite(cipher) == tls13) {
                    jobs.add(new Job(protocol, cipher));
                }
            }
        }

        // Run the probes on virtual threads, limited by a semaphore so we
        // don't flood the server with connections.
        Semaphore permits = new Semaphore(opt.threads());
        List<Probe> results = new ArrayList<>(jobs.size());
        try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<Probe>> futures = new ArrayList<>(jobs.size());
            for (Job job : jobs) {
                futures.add(exec.submit(() -> {
                    permits.acquire();
                    try {
                        return probe(factory, opt, job.protocol(), job.cipher());
                    } finally {
                        permits.release();
                    }
                }));
            }
            for (Future<Probe> f : futures) {
                results.add(f.get());
            }
        }

        Map<String, List<Probe>> byProtocol = results.stream()
                .collect(Collectors.groupingBy(Probe::protocol, LinkedHashMap::new, Collectors.toList()));

        int totalAccepted = 0;
        int insecureCount = 0;
        for (String protocol : PROTOCOLS) {
            if (skipped.containsKey(protocol)) {
                System.out.printf("%-8s skipped: %s%n%n", protocol, skipped.get(protocol));
                continue;
            }
            List<Probe> probes = byProtocol.getOrDefault(protocol, List.of());
            List<String> accepted = probes.stream()
                    .filter(Probe::accepted).map(Probe::cipher).toList();
            totalAccepted += accepted.size();

            if (accepted.isEmpty()) {
                System.out.printf("%-8s not offered%n", protocol);
            } else {
                System.out.printf("%-8s %d cipher suite(s) accepted%n", protocol, accepted.size());
                for (String cipher : accepted) {
                    Strength s = classify(cipher);
                    if (s == Strength.INSECURE || protocol.equals("SSLv3")) insecureCount++;
                    System.out.printf("  %-10s %s%n", "[" + s + "]", cipher);
                }
                reportPreference(factory, opt, protocol, accepted);
            }

            if (opt.verbose()) {
                probes.stream().filter(p -> !p.accepted()).forEach(p ->
                        System.out.printf("  %-10s %s (%s)%n", "[rejected]", p.cipher(), p.detail()));
            }
            System.out.println();
        }

        System.out.printf("Summary: %d accepted protocol/cipher combination(s)", totalAccepted);
        if (insecureCount > 0) {
            System.out.printf(", %d insecure", insecureCount);
        }
        System.out.println();
        if (!opt.legacy()) {
            System.out.println("Note: suites disabled in this JDK (RC4, DES, NULL, anon, ...) always show as "
                    + "rejected unless --legacy is used.");
        }
        return totalAccepted > 0 ? 0 : 3;
    }

    /** Attempts one handshake with exactly one protocol and one cipher suite enabled. */
    private static Probe probe(SSLSocketFactory factory, Options opt, String protocol, String cipher) {
        try {
            Negotiated n = handshake(factory, opt, protocol, new String[]{cipher});
            boolean ok = n.protocol().equals(protocol) && n.cipher().equals(cipher);
            return new Probe(protocol, cipher, ok, ok ? "accepted" : "negotiated " + n);
        } catch (SocketTimeoutException e) {
            return new Probe(protocol, cipher, false, "timeout");
        } catch (IOException | IllegalArgumentException e) {
            return new Probe(protocol, cipher, false, describe(e));
        }
    }

    /**
     * Determines whether the server enforces its own cipher order by offering
     * the accepted suites in forward and reverse order.
     */
    private static void reportPreference(SSLSocketFactory factory, Options opt,
                                         String protocol, List<String> accepted) {
        if (accepted.size() < 2) return;
        try {
            String[] forward = accepted.toArray(String[]::new);
            String[] reverse = accepted.reversed().toArray(String[]::new);
            String a = handshake(factory, opt, protocol, forward).cipher();
            String b = handshake(factory, opt, protocol, reverse).cipher();
            if (a.equals(b)) {
                System.out.printf("  Server enforces its own order; preferred: %s%n", a);
            } else {
                System.out.println("  Server follows the client's cipher order");
            }
        } catch (IOException e) {
            System.out.printf("  Could not determine cipher preference: %s%n", describe(e));
        }
    }

    private static Negotiated handshake(SSLSocketFactory factory, Options opt,
                                        String protocol, String[] ciphers) throws IOException {
        try (Socket raw = new Socket()) {
            raw.connect(new InetSocketAddress(opt.host(), opt.port()), opt.timeoutMs());
            raw.setSoTimeout(opt.timeoutMs());
            try (SSLSocket ssl = (SSLSocket) factory.createSocket(raw, opt.host(), opt.port(), true)) {
                SSLParameters params = ssl.getSSLParameters();
                params.setProtocols(new String[]{protocol});
                params.setCipherSuites(ciphers);
                if (!isIpLiteral(opt.host())) {
                    params.setServerNames(List.of(new SNIHostName(opt.host())));
                }
                ssl.setSSLParameters(params);
                ssl.startHandshake();
                SSLSession session = ssl.getSession();
                return new Negotiated(session.getProtocol(), session.getCipherSuite());
            }
        }
    }

    private static void checkReachable(Options opt) throws IOException {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(opt.host(), opt.port()), opt.timeoutMs());
        } catch (UnknownHostException e) {
            throw new IOException("unknown host: " + opt.host(), e);
        } catch (IOException e) {
            throw new IOException("cannot connect to " + opt.host() + ":" + opt.port()
                    + " (" + describe(e) + ")", e);
        }
    }

    // ---------------------------------------------------------------- helpers

    private static boolean isTls13Suite(String cipher) {
        return cipher.startsWith("TLS_AES_") || cipher.startsWith("TLS_CHACHA20_");
    }

    private static Strength classify(String c) {
        if (c.contains("_NULL_") || c.contains("_anon_") || c.contains("EXPORT")
                || c.contains("RC4") || c.contains("_DES_") || c.contains("DES40")
                || c.endsWith("_MD5")) {
            return Strength.INSECURE;
        }
        if (isTls13Suite(c)) {
            return Strength.STRONG;
        }
        // 3DES (Sweet32), CBC modes, and suites without forward secrecy.
        if (c.contains("3DES") || c.contains("_CBC_") || c.startsWith("SSL_")
                || c.startsWith("TLS_RSA_") || c.startsWith("TLS_ECDH_") || c.startsWith("TLS_DH_")) {
            return Strength.WEAK;
        }
        return Strength.STRONG;
    }

    private static Set<String> disabledAlgorithms() {
        String value = Security.getProperty("jdk.tls.disabledAlgorithms");
        if (value == null || value.isBlank()) return Set.of();
        return Arrays.stream(value.split(","))
                .map(String::trim)
                .filter(t -> !t.isEmpty())
                .map(t -> t.split("\\s+")[0])
                .collect(Collectors.toUnmodifiableSet());
    }

    private static boolean isIpLiteral(String host) {
        return host.contains(":") || IPV4.matcher(host).matches();
    }

    private static String describe(Throwable e) {
        return Objects.requireNonNullElse(e.getMessage(), e.getClass().getSimpleName());
    }

    // ------------------------------------------------------------ arguments

    private static Options parseArgs(String[] args) {
        int timeout = 5000;
        int threads = 8;
        boolean legacy = false;
        boolean verbose = false;
        List<String> positional = new ArrayList<>();

        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "-h", "--help" -> {
                    printUsage();
                    System.exit(0);
                }
                case "-t", "--timeout" -> timeout = parsePositive(requireValue(args, ++i, a), a);
                case "-j", "--threads" -> threads = parsePositive(requireValue(args, ++i, a), a);
                case "--legacy" -> legacy = true;
                case "-v", "--verbose" -> verbose = true;
                default -> {
                    if (a.startsWith("-")) throw new IllegalArgumentException("unknown option " + a);
                    positional.add(a);
                }
            }
        }

        if (positional.isEmpty() || positional.size() > 2) {
            throw new IllegalArgumentException("expected host [port] or host:port");
        }

        String host = positional.get(0);
        int port = 443;

        if (host.startsWith("[")) {                       // [IPv6]:port
            int end = host.indexOf(']');
            if (end < 0) throw new IllegalArgumentException("invalid IPv6 address: " + host);
            String rest = host.substring(end + 1);
            host = host.substring(1, end);
            if (rest.startsWith(":")) port = parsePort(rest.substring(1));
        } else if (host.chars().filter(ch -> ch == ':').count() == 1) {   // host:port
            int idx = host.indexOf(':');
            port = parsePort(host.substring(idx + 1));
            host = host.substring(0, idx);
        }

        if (positional.size() == 2) {
            port = parsePort(positional.get(1));
        }
        if (host.isBlank()) throw new IllegalArgumentException("host must not be empty");

        return new Options(host, port, timeout, threads, legacy, verbose);
    }

    private static String requireValue(String[] args, int i, String option) {
        if (i >= args.length) throw new IllegalArgumentException(option + " requires a value");
        return args[i];
    }

    private static int parsePositive(String s, String option) {
        try {
            int v = Integer.parseInt(s);
            if (v <= 0) throw new NumberFormatException();
            return v;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(option + " must be a positive integer: " + s);
        }
    }

    private static int parsePort(String s) {
        try {
            int p = Integer.parseInt(s);
            if (p < 1 || p > 65535) throw new NumberFormatException();
            return p;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("invalid port: " + s);
        }
    }

    private static void printUsage() {
        System.err.println("""
                Usage: java CipherSuiteScanner.java [options] host [port]
                       java CipherSuiteScanner.java [options] host:port

                Options:
                  -t, --timeout <ms>   connect/read timeout per handshake (default 5000)
                  -j, --threads <n>    max parallel connections (default 8)
                      --legacy         re-enable protocols/ciphers the JDK disables
                                       (SSLv3, TLSv1, TLSv1.1, RC4, 3DES, NULL, anon, ...)
                  -v, --verbose        also list rejected suites with the reason
                  -h, --help           show this help

                Exit codes: 0 = at least one suite accepted, 1 = error,
                            2 = bad arguments, 3 = no suite accepted
                """);
    }

    // --------------------------------------------------------- trust manager

    /**
     * Accepts every certificate. This tool only inspects which cipher suites
     * the server negotiates, so certificate validation would just get in the
     * way (self-signed, expired, wrong hostname). Never use this for real
     * traffic. Extending X509ExtendedTrustManager stops JSSE from wrapping it
     * with extra hostname and algorithm checks.
     */
    private static final class TrustAllManager extends X509ExtendedTrustManager {
        @Override public void checkClientTrusted(X509Certificate[] chain, String authType) {}
        @Override public void checkServerTrusted(X509Certificate[] chain, String authType) {}
        @Override public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) {}
        @Override public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {}
        @Override public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {}
        @Override public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {}
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }
}
