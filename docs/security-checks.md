# Site security checks

[Back to weeb](../README.md)

| Command | Use it to |
| --- | --- |
| `weeb probe example.com` | Check TLS versions and weak cipher suites, certificate trust and expiry, HTTP-to-HTTPS redirects, and security headers in one report. |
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
| TLS | One handshake pinned to each of TLS 1.0, 1.1, 1.2, and 1.3. One offering only RC4 and 3DES suites, and one offering only static-RSA key exchange. The certificate's trust, hostname, and expiry. |
| Plain HTTP | Walks the `http://` URL one redirect at a time until it reaches `https://`. |
| Security headers | Fetches the `https://` URL and applies the `weeb audit` checks. |

| Check | Pass | Warn | Fail |
| --- | --- | --- | --- |
| TLS 1.0, TLS 1.1 | not offered | no answer | offered (deprecated by RFC 8996) |
| TLS 1.2 | offered, or absent when TLS 1.3 is offered | no answer | absent along with TLS 1.3 |
| TLS 1.3 | offered | absent or no answer | |
| Weak ciphers | RC4 and 3DES rejected | no answer | an RC4 or 3DES suite accepted |
| Forward secrecy | static RSA rejected | a `TLS_RSA_*` suite accepted | |
| Certificate | trusted, 30 days or more left | trusted, 14–29 days left | untrusted, wrong host, expired, or under 14 days left |
| HTTPS redirect | 301 or 308 directly to HTTPS on the same host, or plain HTTP is unavailable | temporary redirect or a first hop that does not go directly to same-host HTTPS | content served over HTTP, or redirects never reach HTTPS |

`--fix` shows a suggested change for each warning or failure. JSON reports include suggestions in the `fix` field when available.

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
