# CipherSuiteScanner

A small, dependency-free Java 21 command-line tool that checks which TLS protocol versions and cipher suites a server accepts.

It tries every protocol/cipher combination your JDK knows, one handshake at a time. It reports which ones the server accepts, how strong they are, and whether the server enforces its own cipher order.

## Features

- Tests TLSv1.3, TLSv1.2, TLSv1.1, TLSv1 and SSLv3
- Labels each accepted suite as `STRONG`, `WEAK` or `INSECURE`
- Detects whether the server enforces its own cipher order
- Runs probes in parallel on virtual threads, with a configurable connection limit
- Optional legacy mode to detect outdated protocols and ciphers that the JDK normally blocks
- Sends SNI for hostnames, and supports IPv4 and IPv6 addresses
- Exit codes suitable for scripts and CI pipelines
- Single source file, no build tool or third-party libraries required

## Requirements

- JDK 21 or later

## Quick start

Run it directly with the Java source launcher. No compilation step is needed:

```sh
java CipherSuiteScanner.java example.com
```

The port defaults to 443. You can specify it in any of these ways:

```sh
java CipherSuiteScanner.java example.com 8443
java CipherSuiteScanner.java example.com:8443
java CipherSuiteScanner.java [2001:db8::1]:8443
```

## Building

To compile it to class files instead:

```sh
javac --release 21 CipherSuiteScanner.java
java CipherSuiteScanner example.com
```

To package it as an executable JAR:

```sh
javac --release 21 -d out CipherSuiteScanner.java
jar --create --file cipher-suite-scanner.jar --main-class CipherSuiteScanner -C out .
java -jar cipher-suite-scanner.jar example.com
```

## Usage

```
java CipherSuiteScanner.java [options] host [port]
java CipherSuiteScanner.java [options] host:port
```

| Option | Description | Default |
|---|---|---|
| `-t`, `--timeout <ms>` | Connect and read timeout for each handshake | `5000` |
| `-j`, `--threads <n>` | Maximum number of parallel connections | `8` |
| `--legacy` | Re-enable protocols and ciphers that the JDK disables by default | off |
| `-v`, `--verbose` | Also list rejected suites, with the reason | off |
| `-h`, `--help` | Show help | |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | At least one protocol/cipher combination was accepted |
| `1` | Error, such as an unknown host or a refused connection |
| `2` | Invalid command-line arguments |
| `3` | The server accepted no combination |

## Example output

```
Scanning localhost:4433
Client: Java 21.0.13.1, 17 cipher suites, timeout 2000 ms, 8 parallel connections

TLSv1.3  3 cipher suite(s) accepted
  [STRONG]   TLS_AES_256_GCM_SHA384
  [STRONG]   TLS_AES_128_GCM_SHA256
  [STRONG]   TLS_CHACHA20_POLY1305_SHA256
  Server follows the client's cipher order

TLSv1.2  7 cipher suite(s) accepted
  [STRONG]   TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
  [STRONG]   TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
  [STRONG]   TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  [WEAK]     TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
  [WEAK]     TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
  [WEAK]     TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
  [WEAK]     TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
  Server enforces its own order; preferred: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384

TLSv1.1  skipped: disabled by jdk.tls.disabledAlgorithms (use --legacy to test)

TLSv1    skipped: disabled by jdk.tls.disabledAlgorithms (use --legacy to test)

SSLv3    skipped: disabled by jdk.tls.disabledAlgorithms (use --legacy to test)

Summary: 10 accepted protocol/cipher combination(s)
```

## How it works

1. **Reachability check.** The tool first makes a plain TCP connection, so that an unknown host or a closed port fails fast with a clear error.
2. **Probing.** For each protocol, it pairs the protocol with every matching cipher suite the JDK supports. TLS 1.3 suites are only tried with TLS 1.3, and the older suites only with older protocols. Each pair gets a separate handshake with only that protocol and that suite enabled. If the handshake completes with that exact pair, the server supports it.
3. **Cipher order.** For each protocol with two or more accepted suites, the tool connects twice, offering the accepted suites in forward and then reverse order. If the server picks the same suite both times, it enforces its own preference. Otherwise it follows the client's order.

### Strength classification

| Label | Criteria |
|---|---|
| `STRONG` | TLS 1.3 suites, and AEAD ciphers (GCM, ChaCha20-Poly1305) with forward secrecy (ECDHE/DHE) |
| `WEAK` | CBC mode, 3DES, or no forward secrecy (static RSA, ECDH or DH key exchange) |
| `INSECURE` | NULL encryption, anonymous key exchange, EXPORT grade, RC4, DES or MD5 |

These labels are simple rules based on cipher suite names. They give a quick overview and are not a full security assessment.

## Legacy mode

By default the JDK refuses to use old protocols (SSLv3, TLSv1, TLSv1.1) and weak algorithms (RC4, DES, 3DES, NULL, anonymous suites and others), based on the `jdk.tls.disabledAlgorithms` security property. Without `--legacy`:

- Disabled protocols are skipped and marked as such in the report.
- Disabled cipher suites aren't offered by the client, so they never appear as accepted, even if the server would accept them.

With `--legacy`, the tool clears these restrictions for its own process before the TLS stack starts. This lets you find servers that still accept outdated settings. It doesn't change your JDK installation or any other Java process.

Some algorithms may still be unavailable depending on your JDK build and the operating system's crypto configuration.

## Security notes

- **Certificate validation is deliberately disabled.** The tool only inspects the negotiated protocol and cipher suite, so certificate checks would only get in the way of scanning servers with self-signed, expired or mismatched certificates. No application data is sent. Don't copy the trust-all trust manager into code that handles real traffic.
- **Only scan systems you own or are authorized to test.** A full scan opens dozens to hundreds of connections, which intrusion detection systems may flag. Use `-j 1` to keep the load on the target low.

## Limitations

- Results depend on the client JDK. Suites that your JDK doesn't implement can't be tested, so a server may support more than the tool reports.
- SSLv2 isn't tested, because the JDK doesn't support it.
- The tool reports protocols and cipher suites only. It doesn't check certificates, key exchange groups, signature algorithms or vulnerabilities such as Heartbleed or ROBOT. For a full audit, use a dedicated tool such as [testssl.sh](https://testssl.sh/) or [sslyze](https://github.com/nabla-c0d3/sslyze).
- Servers that rate-limit connections or block repeated handshakes can produce false negatives. In that case, lower `--threads` or raise `--timeout`.

## License

Copyright 2026 Checkmarx

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

See the [LICENSE](LICENSE) file for the full license text.
