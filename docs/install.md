# Install and upgrade

[Back to weeb](../README.md)

## Download a release

Prebuilt binaries run without Go. Pick the archive for your platform under **Assets** on the [latest GitHub release](https://github.com/klobucar/weeb/releases/latest).

| Platform | Archive to download |
| --- | --- |
| macOS | `weeb_<version>_darwin_<arch>.tar.gz` |
| Linux | `weeb_<version>_linux_<arch>.tar.gz` |
| Windows | `weeb_<version>_windows_<arch>.zip` |

Choose `arm64` for Apple Silicon or other 64-bit ARM systems, and `amd64` for 64-bit Intel or AMD systems. On macOS and Linux, `uname -m` reports `arm64` or `aarch64` for ARM and `x86_64` for Intel or AMD.

- **macOS or Linux.** Extract with `tar -xzf` followed by the downloaded filename. Run `./weeb version` from the directory containing the binary.
- **Windows.** Extract the ZIP, then open PowerShell in the extracted directory and run `.\weeb.exe version`.

To run `weeb` from any directory, move the binary into a directory on your `PATH`. On Windows, you can also add the extracted directory to your user `Path` and open a new terminal.

To verify the download, compare the archive's SHA-256 hash with the entry for that filename in the release's `checksums.txt`. Use `shasum -a 256` on macOS, `sha256sum` on Linux, or `Get-FileHash -Algorithm SHA256` in PowerShell, followed by the archive filename.

## Install with Go

With Go 1.26 or later, run the following command. Make sure your Go binary directory is on `PATH` (`GOBIN`, or the `bin` directory inside `GOPATH` if `GOBIN` is unset).

```sh
go install github.com/klobucar/weeb@latest
```

## Build from source

From the repository root, run `go build -o weeb .` on macOS or Linux, or `go build -o weeb.exe .` on Windows.

## Upgrade

For a prebuilt binary, extract the newer release archive for your platform and replace the old executable. For a Go install, rerun `go install github.com/klobucar/weeb@latest`.

Run `weeb version` to confirm the installed binary, then [send your first request](../README.md#send-your-first-request).
