package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// version is the single source of truth for the version reported by
// -v, --version and the version subcommand.
const version = "0.1.0"

// commandDeps is the boundary between the CLI layer (this file) and the
// transport layer (client.go / server.go). Tests replace these functions to
// inspect the parsed configuration without opening sockets.
type commandDeps struct {
	client func(ctx context.Context, opts clientOptions, stdin io.Reader, stdout io.Writer, logger *slog.Logger) error
	server func(ctx context.Context, opts serverOptions, logger *slog.Logger) error
}

// clientOptions is the typed configuration the CLI hands to the client
// transport layer.
type clientOptions struct {
	url  string
	bind string
	kex  tlsKEX
}

// serverOptions is the typed configuration the CLI hands to the server
// transport layer. Conf is read by the transport layer, not here.
type serverOptions struct {
	listen  string
	proxyTo string
	conf    string
	kex     tlsKEX
}

type globalOptions struct {
	logFile  string
	logLevel string
}

// newRootCmd builds a fresh command tree for one invocation. Every flag is
// bound to a variable local to this call, so repeated executions in tests (or
// in a long-lived process) cannot leak state into each other.
//
// Arguments are passed through untouched: Cobra/pflag's native syntax is the
// only supported one (long flags use --, shorthands use a single -). The
// legacy Go flag spellings (-bind, -listen, ...) are intentionally not
// supported.
//
// The root command is deliberately not runnable and leaves Args unset: Cobra
// then shows help when no subcommand is given and adds "Did you mean this?"
// suggestions for unknown commands. Stdout/stderr are Cobra's process
// defaults, which keeps help on stdout and errors/usage on stderr.
func newRootCmd(deps commandDeps, stdin io.Reader) *cobra.Command {
	var global globalOptions

	root := &cobra.Command{
		Use:   "quicssh-go",
		Short: "SSH over QUIC proxy (Go rewrite of quicssh-rs)",
		Long: `quicssh-go is a QUIC proxy that lets you reach an SSH server over QUIC
without patching either ssh or sshd.`,
		Version: version,
	}
	root.SetIn(stdin)

	root.PersistentFlags().StringVar(&global.logFile, "log", "", "Log file (default: stderr)")
	root.PersistentFlags().StringVar(&global.logLevel, "log-level", "error", "error|warn|info|debug")

	var bind, clientKEX string
	clientCmd := &cobra.Command{
		Use:   "client <URL>",
		Short: "Run the stdin/stdout -> QUIC proxy client (for ssh ProxyCommand)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			kex, err := parseTLSKEX(clientKEX)
			if err != nil {
				return err
			}
			logger, closeLog, err := newLogger(global.logFile, global.logLevel, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			defer func() {
				if cerr := closeLog(); cerr != nil && err == nil {
					err = fmt.Errorf("close log file: %w", cerr)
				}
			}()
			opts := clientOptions{url: args[0], bind: bind, kex: kex}
			return deps.client(cmd.Context(), opts, cmd.InOrStdin(), cmd.OutOrStdout(), logger)
		},
	}
	clientCmd.Flags().StringVar(&clientKEX, "tls-kex", "ecdhe", tlsKEXHelp)
	clientCmd.Flags().StringVarP(&bind, "bind", "b", "", "Client address to bind to")

	var listen, proxyTo, conf, serverKEX string
	serverCmd := &cobra.Command{
		Use:   "server",
		Short: "Run the QUIC -> sshd proxy server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			kex, err := parseTLSKEX(serverKEX)
			if err != nil {
				return err
			}
			logger, closeLog, err := newLogger(global.logFile, global.logLevel, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			defer func() {
				if cerr := closeLog(); cerr != nil && err == nil {
					err = fmt.Errorf("close log file: %w", cerr)
				}
			}()
			opts := serverOptions{listen: listen, proxyTo: proxyTo, conf: conf, kex: kex}
			return deps.server(cmd.Context(), opts, logger)
		},
	}
	serverCmd.Flags().StringVar(&serverKEX, "tls-kex", "ecdhe", tlsKEXHelp)
	serverCmd.Flags().StringVarP(&listen, "listen", "l", "0.0.0.0:4433", "Address to listen on")
	serverCmd.Flags().StringVarP(&proxyTo, "proxy-to", "p", "", "Address of the ssh server [default: 127.0.0.1:22]")
	serverCmd.Flags().StringVarP(&conf, "conf", "F", "", "Path to a TOML config file with a [proxy] table")

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Show version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			root := cmd.Root()
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s version %s\n", root.Name(), root.Version)
			return err
		},
	}

	root.AddCommand(clientCmd, serverCmd, versionCmd)
	return root
}

// newLogger builds the per-run logger and a function that releases its
// destination. A log file is opened in append mode and closed when the
// command finishes; without --log the diagnostics go to the command's stderr.
//
// The logger is deliberately not installed with slog.SetDefault: the
// transport layer receives it explicitly, so no package-level state is
// mutated and `client` stdout can never receive diagnostics.
func newLogger(logFile, levelName string, stderr io.Writer) (*slog.Logger, func() error, error) {
	level, err := parseLogLevel(levelName)
	if err != nil {
		return nil, nil, err
	}
	out := stderr
	closeLog := func() error { return nil }
	if logFile != "" {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, nil, fmt.Errorf("open log file: %w", err)
		}
		out = f
		closeLog = f.Close
	}
	logger := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: level}))
	return logger, closeLog, nil
}

func parseLogLevel(name string) (slog.Level, error) {
	switch strings.ToLower(name) {
	case "", "error":
		return slog.LevelError, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "info":
		return slog.LevelInfo, nil
	case "debug", "trace":
		return slog.LevelDebug, nil
	default:
		return 0, fmt.Errorf("unknown --log-level %q", name)
	}
}
