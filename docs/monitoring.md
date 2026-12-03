# Monitoring

[Back to weeb](../README.md)

Add `--check` (alias `--nagios`) to an HTTP request, `weeb cert`, `weeb audit`, or `weeb probe` to use it as a monitoring plugin with tools such as Nagios and Icinga. The default format is a single verdict line on stdout, such as `HTTP OK - message|perfdata`. The exit code carries the same verdict.

| Exit code | Verdict |
| --- | --- |
| 0 | OK |
| 1 | WARNING |
| 2 | CRITICAL |
| 3 | UNKNOWN |

## HTTP checks

```sh
weeb https://api.example.com/health --check \
  --expect-status 2xx --expect-body '"status":[[:space:]]*"ok"' \
  -w 500ms -c 2s
```

| Option | Effect |
| --- | --- |
| `--expect-status STATUS` | Accept codes, ranges, or classes such as `200`, `200-204,301`, or `2xx`. The default accepts status codes below 400. |
| `--expect-body REGEXP` | Require a match against the response body using Go regular expression syntax. A failed match is CRITICAL. |
| `-w, --warn DURATION` | Set the response time threshold for WARNING, such as `500ms`. |
| `-c, --crit DURATION` | Set the response time threshold for CRITICAL, such as `2s`. |

For HTTPS responses, the performance data includes the leaf certificate's `days_until_expiry` alongside response time and body size. HTTPS checks validate the server certificate. Use a certificate check to alert on expiry thresholds.

### Header and JSON assertions

Repeat `--expect-header` and `--expect-json` to add assertions. Any failed assertion is CRITICAL.

```sh
weeb https://api.example.com/health --check \
  --expect-header 'Content-Type: ^application/json' --expect-header '!X-Debug' \
  --expect-json '.status == "ok"' --expect-json '.data.items | length >= 1'
```

| Option | Passes when |
| --- | --- |
| `--expect-header 'Name'` | The header is present. |
| `--expect-header 'Name: RE'` | A header value matches the Go regular expression. |
| `--expect-header '!Name'` | The header is absent. |
| `--expect-json 'EXPR'` | The response body is JSON and satisfies the expression. |

JSON assertions accept jq-like paths such as `.items[0].id` or `.["key with spaces"]`. Negative indices count from the end. A bare path passes when its value exists and is neither `null` nor `false`. A missing key reads as `null`.

Use `==` or `!=` with JSON literals, `<`, `<=`, `>`, or `>=` with numbers or strings, and `=~` with a double-quoted Go regular expression such as `.version =~ "^2\."`. `| length` is the supported function. The response is still subject to `--max-body`.

Invalid assertion syntax returns UNKNOWN. The plugin line gives the first failure and the number of additional failures. Assertions run in the order status, body regex, headers, then JSON. Repeated flags in the same group preserve their order.

## Certificate checks

```sh
weeb cert example.com --check -w 30 -c 14
```

`-w` / `--warn` sets the leaf expiry warning threshold in whole days (default 30). `-c` / `--crit` sets the critical threshold (default 14). An untrusted chain is CRITICAL unless you pass `-k`. An expired leaf is always CRITICAL. A failed connection or handshake is UNKNOWN.

Certificate checks accept the connection options and [local files](tls.md#inspect-a-certificate-file) described in the TLS guide.

## JSON verdicts

Add `--json` to a check to receive a single JSON object. The exit code still carries the verdict.

```sh
weeb https://api.example.com/health --check --json -w 500ms
weeb cert example.com --check --json
```

The object contains `check` (`http`, `cert`, `audit`, or `probe`), `status`, `code`, and `message`. When measurements are available, `metrics` contains values such as `time_ms`, `size_bytes`, or `days_until_expiry`. HTTP checks also report their outcomes in `assertions`, with each expected condition, pass or fail, and the observed value when available. For the chain, SANs, fingerprints, and other certificate details, run `weeb cert HOST --json`.

## Site probes

Use `weeb probe HOST --check` to alert on TLS, certificate, redirect, and header findings. Use `weeb audit URL --check` for header checks alone. Add `--json` to either command for the verdict object. See [Site security checks](security-checks.md) for the grading rules and report options.

For a distribution of request timings, use [latency benchmarks](http.md#latency-benchmarks).
