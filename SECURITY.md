# Security Policy

## Supported versions

The `main` branch is the supported version. No tagged release exists yet, so
there is no backport window.

## Reporting a vulnerability

Use GitHub private vulnerability reporting: open the repository's **Security**
tab and choose **Report a vulnerability**. Do not open a public issue with
vulnerability details.

If the private reporting form is unavailable, open a public issue titled
"Private security contact requested" without technical details and ask the
maintainer to enable private reporting.

Please include the affected version or commit, a reproduction, and the impact
you observed. Avoid including real credentials, private keys, or client data.

## Security model and known limitations

- TLS certificate verification is skipped by design, matching quicssh-rs. The
  server certificate is self-signed, and the SSH host key is the trust anchor.
  Keep SSH host key verification enabled.
- The QUIC layer provides transport encryption but does not authenticate the
  server by itself. Do not treat QUIC as an application-level trust boundary.
- The server proxies to an SSH server. Expose it only on networks you trust,
  keep sshd patched and hardened, and use a firewall where possible.
- This project has not had an independent security audit.

## Scope

Reports about session or goroutine retention, proxy correctness, the CLI,
QUIC/TLS configuration, and dependency vulnerabilities are in scope.
