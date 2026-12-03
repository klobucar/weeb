# weeb

<p align="center">
  <img src="assets/weeb-header.png" alt="weeb — a colorful terminal HTTP client" width="100%">
</p>

[![CI](https://github.com/klobucar/weeb/actions/workflows/ci.yml/badge.svg)](https://github.com/klobucar/weeb/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/klobucar/weeb)](https://github.com/klobucar/weeb/releases/latest)
[![MIT license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

weeb is a terminal HTTP client. Build requests and browse responses in an interactive interface, or pipe the response body into tools like `jq`. You can paste a curl command, inspect a TLS certificate chain, probe a site's security, or check an endpoint from a monitoring job.

## Install

### Download a release

Prebuilt binaries run without Go. Pick the archive for your platform under **Assets** on the [latest GitHub release](https://github.com/klobucar/weeb/releases/latest).

| Platform | Archive to download |
| --- | --- |
| macOS | `weeb_<version>_darwin_<arch>.tar.gz` |
| Linux | `weeb_<version>_linux_<arch>.tar.gz` |
| Windows | `weeb_<version>_windows_<arch>.zip` |

Choose `arm64` for Apple Silicon or other 64-bit ARM systems, and `amd64` for 64-bit Intel or AMD systems. On macOS and Linux, `uname -m` reports `arm64` or `aarch64` for ARM and `x86_64` for Intel or AMD.

On macOS or Linux, extract the archive with `tar -xzf <archive>` using the downloaded filename, then run `./weeb version` from the directory containing the binary. On Windows, extract the ZIP and run `.\weeb.exe version` from the extracted directory in PowerShell.

To run `weeb` from any directory, move the binary into a directory on your `PATH`. To upgrade, download and extract the newer archive for your platform and replace the old binary.

To verify the download, compare the archive's SHA-256 hash with the entry for that filename in the release's `checksums.txt`. Use `shasum -a 256` on macOS, `sha256sum` on Linux, or `Get-FileHash -Algorithm SHA256` in PowerShell, followed by the archive filename.

### Install with Go

With Go 1.26 or later, run the following command. Make sure your Go binary directory is on `PATH` (`GOBIN`, or `$(go env GOPATH)/bin` if `GOBIN` is unset).

```sh
go install github.com/klobucar/weeb@latest
```

To build from a checkout, run `go build -o weeb .` from the repository root.

## Send your first request

```sh
weeb https://example.com
```

Press **Ctrl+S** to send. Use **Tab** to move between fields and into the response pane, where you can expand and collapse sections. Run `weeb` on its own to start with an empty request.

![Building a request, sending it, toggling pretty and raw views, and folding the response](assets/demo.gif)

Pipe the same command to run it once and read the body from stdout. Use `--no-tui` to run it once directly in a terminal.

```sh
weeb https://api.example.com/me | jq .
weeb https://example.com --no-tui
```

## Probe a site's security

```sh
weeb probe example.com --fix
```

One report covers the TLS versions and cipher suites the server accepts, its certificate, whether plain http redirects to https, and its security headers. Add `--fix` to show a one-line fix under each warning and failure. In the interactive interface, press **Ctrl+L** to probe the current URL's host. Add `--json` for scripts or `--check` for monitoring.

![Probing example.com: TLS versions, ciphers, certificate, the http to https redirect, and security headers, each with a fix](assets/probe.gif)

## Documentation

| Guide | Covers |
| --- | --- |
| [HTTP from the command line](docs/http.md) | Request flags, output and timing, curl import and export, history, and shell completions |
| [Interactive interface](docs/tui.md) | Editing requests, folding responses, and keyboard shortcuts |
| [Request files](docs/request-files.md) | Running `.http` files, file variables, and environments |
| [TLS certificates](docs/tls.md) | Certificate chains, STARTTLS, SNI, mutual TLS, and PEM export |
| [Monitoring](docs/monitoring.md) | HTTP and certificate checks, security header audits, site probes, thresholds, exit codes, and JSON verdicts |
| [Configuration](docs/configuration.md) | Environment variables, default headers, error personas, and logging |

Run `weeb --help` for the command-line reference. If you downloaded a release archive, find the guides in the [GitHub repository](https://github.com/klobucar/weeb).

## Security

To report a vulnerability, follow [SECURITY.md](SECURITY.md). Please don't open a public issue.

## License

[MIT](LICENSE) © Jonathon Klobucar
