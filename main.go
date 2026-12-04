// Command quicssh-go is a Go rewrite of quicssh-rs
// (https://github.com/oowl/quicssh-rs): a QUIC proxy that lets you reach an
// SSH server over QUIC without patching either ssh or sshd.
//
// Usage:
//
//	quicssh-go [--log <file>] [--log-level <level>] server [options]
//	quicssh-go [--log <file>] [--log-level <level>] client [options] quic://host[:port]
//
// The wire protocol is unchanged from the Rust version: one QUIC connection,
// one bidirectional stream, raw SSH bytes in both directions. See README.md
// for the one exception (ALPN) and for why this rewrite exists.
package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"
)

const alpn = "quicssh"

// defaultCommandDeps wires the CLI to the real transport layer. Tests pass
// their own commandDeps to runWithDeps instead.
var defaultCommandDeps = commandDeps{
	client: runClient,
	server: runServer,
}

func main() {
	os.Exit(runWithDeps(os.Args[1:], os.Stdin, defaultCommandDeps))
}

// runWithDeps executes one CLI invocation and returns the process exit code.
// Signals cancel the context handed to the transport layer. Error reporting is
// Cobra's default (Error: plus usage on stderr); main only maps failure to 1.
func runWithDeps(args []string, stdin io.Reader, deps commandDeps) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if args == nil {
		args = []string{}
	}
	cmd := newRootCmd(deps, stdin)
	cmd.SetArgs(args)
	if err := cmd.ExecuteContext(ctx); err != nil {
		return 1
	}
	return 0
}
