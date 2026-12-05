# Site security checks

[Back to weeb](../README.md)

| Command | Use it to |
| --- | --- |
| `weeb probe example.com` | Check TLS versions, weak cipher suites, post-quantum key exchange, certificate trust, expiry, and key, HTTP-to-HTTPS redirects, and security headers in one report. |
| `weeb audit https://example.com/login` | Check security headers on a specific page after redirects. |
| `weeb cert example.com` | Inspect the certificate chain and negotiated TLS connection. See [TLS certificates](tls.md). |

## Site probes

`weeb probe` accepts a hostname, `host:port`, or URL. For a first run, add `--fix` to see suggested changes alongside the findings.

```sh
weeb probe example.com --fix
weeb probe example.com --check
weeb probe example.com --json | jq '.sections[].findings[] | select(.grade != "pass")'
```

### Read the report

| Section | Checks |
| --- | --- |
| TLS | One handshake pinned to each of TLS 1.0, 1.1, 1.2, and 1.3. Handshakes offering only RC4 and 3DES suites, only static-RSA key exchange, and only ECDHE AES-CBC suites. Two TLS 1.3 handshakes, one offering only ML-KEM-1024 (`SecP384r1MLKEM1024`) and one offering only the ML-KEM-768 hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`). The certificate's trust, hostname, expiry, and key. |
| Plain HTTP | Walks the `http://` URL one redirect at a time until it reaches `https://`. |
| Security headers | Fetches the `https://` URL and applies the `weeb audit` checks. |

| Check | Pass | Warn | Fail |
| --- | --- | --- | --- |
| TLS 1.0, TLS 1.1 | not offered | no answer | offered (deprecated by RFC 8996) |
| TLS 1.2 | offered, or absent when TLS 1.3 is offered | no answer | absent along with TLS 1.3 |
| TLS 1.3 | offered | absent or no answer | |
| Weak ciphers | RC4 and 3DES rejected | no answer | an RC4 or 3DES suite accepted |
| Forward secrecy | static RSA rejected | a `TLS_RSA_*` suite accepted | |
| AEAD ciphers | CBC suites rejected | an ECDHE AES-CBC suite accepted, or no answer | |
| Post-quantum key exchange | ML-KEM-1024 (`SecP384r1MLKEM1024`) negotiated | only an ML-KEM-768 hybrid, no ML-KEM, TLS 1.3 absent, or no answer | |
| Certificate | trusted, 30 days or more left | trusted, 14–29 days left | untrusted, wrong host, expired, or under 14 days left |
| Certificate key | ECDSA P-384 or larger, RSA 3072 or larger, Ed25519 | ECDSA P-256, RSA 2048–3071 | RSA under 2048 |
| HTTPS redirect | 301 or 308 directly to HTTPS on the same host, or plain HTTP is unavailable | temporary redirect or a first hop that does not go directly to same-host HTTPS | content served over HTTP, or redirects never reach HTTPS |

`--fix` shows a suggested change for each warning or failure. JSON reports include suggestions in the `fix` field when available.

### Post-quantum and December 2026 guidance

The AEAD ciphers, post-quantum key exchange, and certificate key checks follow guidance published in December 2026. Most sites don't meet it yet, so falling short warns and never fails. The one exception is an RSA key under 2048 bits.

- **Post-quantum key exchange.** NSA advises an [immediate transition to post-quantum cryptography](https://www.nsa.gov/). Its CNSA 2.0 suite uses ML-KEM-1024 for key establishment. Mozilla asks web servers for [`X25519MLKEM768`](https://blog.mozilla.org/en/mozilla/post-quantum-transition/), or P-384 key exchange where that can't be deployed. A server that offers only ML-KEM-768 meets Mozilla's request but not CNSA 2.0, so it warns. Probe offers ML-KEM-1024 as the `SecP384r1MLKEM1024` hybrid.
- **Certificate key.** Let's Encrypt [recommends](https://letsencrypt.org/2026/12/03/crypto-algorithms) ECDSA P-384, or RSA 3072, as the default for new certificates. With certbot, request one with `--key-type ecdsa --elliptic-curve secp384r1`.
- **AEAD ciphers.** NSA guidance and Mozilla's Intermediate profile allow only AES-GCM and ChaCha20-Poly1305 suites on TLS 1.2. Go servers with default settings still accept ECDHE-CBC suites, so they get this warning.

The report's connection line and the JSON `tls.key_exchange` field show the key exchange group of the default handshake, for example `X25519MLKEM768`.

### Probe from the interactive interface

Open a URL and press **Ctrl+L**. Tab into the report, select a section with **Left/Right**, and press **Enter** to expand or collapse it. Press **f** to toggle fixes or **Ctrl+L** to return to the response.

### Connection and output options

| Option | Effect |
| --- | --- |
| `--fix` | Show suggestions in the text report. |
| `--json` | Print the full report as JSON, or a verdict with `--check`. |
| `--check`, `--nagios` | Emit a [monitoring verdict](monitoring.md#site-probes) and set the exit code. |
| `-H, --header 'Name: value'` | Add a header to the HTTPS fetch. Repeat for multiple headers. |
| `-k, --insecure` | Fetch and grade HTTPS headers even when the certificate is untrusted. |
| `--timeout DURATION` | Set the time limit for each handshake or request. The default is 10 seconds. |
| `--persona MODE` | Set the [error voice](configuration.md#error-messages) for connection failures. |

TLS coverage is limited to what Go’s TLS client can offer. SSLv3, export, NULL, and DHE suites are outside that coverage. A port in the argument applies to its scheme (https for a bare host), and the other scheme keeps its default port. The handshakes and endpoint checks run concurrently.

Custom headers go to the HTTPS fetch only. Probe ignores `WEEB_TOKEN` and `WEEB_HEADERS`. An untrusted certificate always fails the certificate check. Pass `-k` if you also need the header assessment for that host.

The probe exits 0 once the report is printed and 1 when neither https nor http answers. With `--check`, a fail is CRITICAL, a warning is WARNING, and an unreachable host is UNKNOWN. The verdict's metrics include `days_until_expiry` and `http_status` when available.

## Security header audits

`weeb audit` sends a GET and grades the final response's security headers after redirects. A bare host uses HTTPS.

```sh
weeb audit example.com
weeb audit https://example.com --check
weeb audit https://example.com --json | jq '.findings[] | select(.grade != "pass")'
```

At a terminal, the report shows each finding and its reason. JSON reports include `url`, `status`, `redirects`, `findings`, and the `pass`, `warn`, and `fail` totals. Cookie findings show names and attributes while keeping cookie values out of the report.

`--fix` shows suggestions for header warnings and failures. The audit exits 0 when the report is available and 1 when the fetch fails. With `--check`, findings affect the exit code. A fail produces CRITICAL, a warning produces WARNING, and a failed fetch produces UNKNOWN. Add `--json` for the verdict object. Use `-H` for repeatable request headers, `--timeout` for the fetch timeout, or `--persona` for fetch errors.

### Audit grading rules

| Check | Pass | Warn | Fail |
| --- | --- | --- | --- |
| `Strict-Transport-Security` | max-age ≥ 6 months with includeSubDomains | shorter max-age, no includeSubDomains, `preload` without the preload list's requirements | missing, no or zero max-age, page served over plain http |
| `Content-Security-Policy` | scripts restricted | `'unsafe-inline'` (without a nonce or hash), `'unsafe-eval'`, wildcard script sources (`*`, `https:`, …), no script-src/default-src, report-only | missing |
| `X-Content-Type-Options` | `nosniff` | | missing or any other value |
| Clickjacking | CSP `frame-ancestors`, or `X-Frame-Options` `DENY`/`SAMEORIGIN` | `ALLOW-FROM`, conflicting values | neither, or `frame-ancestors *` |
| `Referrer-Policy` | `no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin` | missing, `origin`, `origin-when-cross-origin`, `no-referrer-when-downgrade` | `unsafe-url` |
| `Permissions-Policy` | set | missing, or only the legacy `Feature-Policy` | |
| `Cross-Origin-Opener-Policy` | `same-origin`, `same-origin-allow-popups` | missing, `unsafe-none` | |
| `Cross-Origin-Resource-Policy` | `same-origin`, `same-site` | missing, `cross-origin` | |
| `Set-Cookie` | every cookie `Secure`, `HttpOnly` and `SameSite` | a cookie without `HttpOnly` or `SameSite` | a cookie without `Secure` |
| CORS | no CORS headers, or `*` without credentials | `Allow-Origin: null` | `*` or `null` with `Allow-Credentials: true` |
| Info leaks | no version in `Server` | a version in `Server` or any `X-Powered-By`/`X-AspNet-Version` | |

HSTS preload is optional. When a response sends multiple enforced CSP policies, a CSP weakness counts only if all of the policies allow it.
