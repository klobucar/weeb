# weeb

[![CI](https://github.com/klobucar/weeb/actions/workflows/ci.yml/badge.svg)](https://github.com/klobucar/weeb/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/klobucar/weeb)](https://github.com/klobucar/weeb/releases/latest)
[![MIT license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

weeb is a terminal HTTP client for working with APIs and checking HTTPS sites. Build requests and fold responses in the interactive interface, run the same requests from scripts, or probe a site for TLS, redirect, and security header issues.

[Install](#install) · [Quick start](#send-your-first-request) · [Site probe](#probe-a-sites-security) · [Guides](#documentation)

<p align="center">
  <img src="assets/weeb-header.png" alt="weeb — a colorful terminal HTTP client" width="100%">
</p>

## Install

Download the archive for macOS, Linux, or Windows from the [latest GitHub release](https://github.com/klobucar/weeb/releases/latest). Extract it and put the binary on your `PATH`. See the [installation guide](docs/install.md) for archive names, checksums, and upgrades.

If you have Go 1.26 or later, you can also install with Go.

```sh
go install github.com/klobucar/weeb@latest
```

## Send your first request

Open a request and press **Ctrl+S** to send it. Press **Tab** to move into the response pane, then use **Left/Right** to select a section and **Enter** to expand it.

```sh
weeb https://example.com
```

Add `--no-tui` to send one request directly. Piping or redirecting stdout also switches to command-line mode.

```sh
weeb https://example.com --no-tui
```

## Probe a site's security

```sh
weeb probe example.com --fix
```

The report shows accepted TLS versions and weak ciphers, certificate trust and expiry, the HTTP-to-HTTPS redirect, and security headers. `--fix` prints a suggested change under each warning or failure. In the interactive interface, press **Ctrl+L** to open the probe for the current URL. See [Site security checks](docs/security-checks.md) for probe options and when to use `audit` or `cert`.

![A weeb probe report with TLS, redirect, and security header findings](assets/probe.gif)

## Documentation

| I want to… | Guide |
| --- | --- |
| Download, verify, install, or upgrade weeb | [Install and upgrade](docs/install.md) |
| Build a request, fold a response, or browse a local file | [Interactive interface](docs/tui.md) |
| Script an HTTP request, import curl, or benchmark latency | [HTTP command line](docs/http.md) |
| Run saved requests with variables and environments | [.http request files](docs/request-files.md) |
| Check a site's TLS, redirects, or security headers | [Site security checks](docs/security-checks.md) |
| Inspect a live certificate chain or a PEM/DER file | [TLS certificates](docs/tls.md) |
| Alert on endpoint failures, latency, or certificate expiry | [Monitoring](docs/monitoring.md) |
| Set a base URL, default headers, or logging | [Configuration](docs/configuration.md) |

Run `weeb --help` for command-line help. Release archive readers can find the guides in the [GitHub repository](https://github.com/klobucar/weeb).

## Security

To report a vulnerability, follow [SECURITY.md](SECURITY.md). Please don't open a public issue.

## License

[MIT](LICENSE) © Jonathon Klobucar
