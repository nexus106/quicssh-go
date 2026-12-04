# Contributing to quicssh-go

Thanks for helping improve quicssh-go. The project is a Go reimplementation of
[quicssh-rs](https://github.com/oowl/quicssh-rs); see [NOTICE](NOTICE) for the
upstream attribution and [LICENSE](LICENSE) for the MIT terms.

## Before you start

- Search existing issues and pull requests before opening a new one.
- Open an issue for a large behavior change, a CLI change, or a new dependency.
- Report security issues privately; see [SECURITY.md](SECURITY.md).

## Development

Go 1.26 or newer is required.

```console
$ git clone https://github.com/nexus106/quicssh-go.git
$ cd quicssh-go
$ go build -o quicssh-go .
$ go test ./...
$ go test -race ./...
$ go vet ./...
```

The integration suite uses an in-memory QUIC transport and, when the
environment allows it, a real UDP loopback transport. The UDP test skips when
UDP is blocked; the in-memory test still runs.

## Making changes

- Keep each change focused and explain why it is needed.
- Add or update tests for behavior changes.
- Run `gofmt -w` on changed Go files.
- Update `README.md` and `README.ja.md` when user-facing behavior or the CLI
  changes.
- Do not commit the built binary. `quicssh-go` is already in `.gitignore`.

## Pull requests

Describe the problem, the change, and the commands you ran. Link the related
issue when there is one. Keep pull requests small enough to review.

By contributing, you agree that your contribution is licensed under the MIT
License in [LICENSE](LICENSE).
