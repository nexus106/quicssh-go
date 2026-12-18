# quicssh-go: SSH over QUIC proxy in Go

quicssh-go is a QUIC proxy for SSH written in Go. It lets you reach an SSH server over QUIC without patching ssh or sshd, using one QUIC connection and one bidirectional stream for raw SSH bytes. It is a Go rewrite of quicssh-rs that makes session teardown explicit and testable.

日本語版は [README.ja.md](README.ja.md) にあります。

[![CI](https://github.com/nexus106/quicssh-go/actions/workflows/ci.yml/badge.svg)](https://github.com/nexus106/quicssh-go/actions/workflows/ci.yml)

## Architecture

```mermaid
flowchart LR
    ssh["ssh client"] -->|"stdin / stdout"| client["quicssh-go client"]
    client -->|"QUIC / UDP"| server["quicssh-go server"]
    server -->|"TCP"| sshd["sshd :22"]
```

The client and the server exchange one QUIC connection with one bidirectional stream. The ssh client starts the local proxy through ProxyCommand and talks to it over stdin/stdout, so neither ssh nor sshd needs a patch.

## Quickstart

Requires Go 1.26 or newer (quic-go v0.65).

```console
$ go build -o quicssh-go .
$ ./quicssh-go server -l 0.0.0.0:4433 -p 127.0.0.1:22
```

On the client machine, add this to `~/.ssh/config`:

```sshconfig
Host myserver
    HostName example.com
    User root
    Port 4433
    ProxyCommand /path/to/quicssh-go client quic://%h:%p
```

Run `ssh myserver`. The port defaults to 4433 when the URL omits it. Use `-b` / `--bind` to select the local UDP bind address.

## Platforms

Runtime tests run on Linux amd64. Linux arm64, macOS (amd64 and arm64), and Windows amd64 are build-only targets. The systemd unit is Linux-only.

The server accepts `-l` / `--listen` (default `0.0.0.0:4433`), `-p` / `--proxy-to` (default `127.0.0.1:22`), and `-F` / `--conf` for SNI routing:

```toml
[proxy]
default = "127.0.0.1:22"
"example.com" = "127.0.0.1:2222"
```

Quote SNI keys that contain dots. The global flags `--log` and `--log-level` work before or after the subcommand. Run `quicssh-go --help` for the full CLI, including `completion` for bash, zsh, fish, and PowerShell.

Both `client` and `server` accept `--tls-kex` to select the QUIC TLS key exchange:

- `ecdhe` (default) allows only classical elliptic-curve key exchanges.
- `auto` uses Go's defaults, which allow both hybrid and classical key exchanges.
- `mlkem` requires the hybrid `X25519MLKEM768` group and fails the handshake if the peer does not support it.

To require hybrid key exchange on both ends, run the server with `quicssh-go server --tls-kex=mlkem` and use `quicssh-go client --tls-kex=mlkem quic://%h` in the SSH `ProxyCommand`.
The flag applies to the QUIC tunnel. The SSH client and server negotiate their own key exchange.

## Run as a service

For an always-on server, install the bundled systemd unit:

```console
$ go build -o quicssh-go .
$ sudo install -m 0755 quicssh-go /usr/bin/quicssh-go
$ sudo install -m 0644 quicssh-go.service /etc/systemd/system/quicssh-go.service
$ sudo systemctl daemon-reload
$ sudo systemctl enable --now quicssh-go
```

The unit runs `quicssh-go server`, restarts on failure, and writes logs to journald. Add flags with `systemctl edit quicssh-go`:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/quicssh-go server --conf /etc/quicssh-go.toml
```

The unit sets `ProtectHome=yes`, so keep configuration files outside `/home`. `DynamicUser=yes` also means a root-owned log path is not writable; prefer journald or a directory the service owns. Check logs with `journalctl -u quicssh-go -f`.

## Session lifecycle

The design goal is that every session ends in bounded time. `io.Copy` returns on EOF, the destination is half-closed, and a 10 second grace period closes both sides if the other direction stalls. Copy buffers come from a `sync.Pool`, and the client closes its single-connection `quic.Transport` when the QUIC connection ends. The regression test in `integration_test.go` checks that 30 finished sessions do not accumulate goroutines.

quicssh-rs was the starting point. This rewrite makes EOF terminal in every direction and tests the teardown path explicitly.

## Security

TLS certificate verification is skipped, matching quicssh-rs. The server certificate is self-signed and SSH authenticates the host with its host key. TLS does not authenticate the server by itself, so keep SSH host key verification enabled. The QUIC layer is a transport, not a trust boundary. See [SECURITY.md](SECURITY.md) before exposing the server.

## Compatibility

The wire format is one QUIC connection with one bidirectional stream carrying raw SSH bytes. The Go implementation sets ALPN to `quicssh`; quicssh-rs does not negotiate ALPN. A Go client against a Rust server, or the reverse, is untested and discouraged. Replace both sides together.

See the [CLI design notes](docs/superpowers/specs/2026-11-29-cobra-cli-design.md) for the command layout and test plan.

## Contributing

Bug reports and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a large change. Report security issues through [SECURITY.md](SECURITY.md), not a public issue.

Built and maintained by [nexus106](https://github.com/nexus106). Based on [quicssh-rs](https://github.com/oowl/quicssh-rs) by Jun Ouyang.

## License

MIT. quicssh-go is a Go reimplementation of [quicssh-rs](https://github.com/oowl/quicssh-rs) by Jun Ouyang. The upstream copyright notice is retained in [LICENSE](LICENSE) and [NOTICE](NOTICE).
