package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

type cliResult struct {
	stdout string
	stderr string
	err    error
}

// captureStdio redirects the process standard streams while fn runs. Cobra
// writes help to os.Stdout and errors/usage to os.Stderr, so capturing the
// process streams exercises the same routing as the real binary.
func captureStdio(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	dir := t.TempDir()
	outFile, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	errFile, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = outFile, errFile
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()

	fn()

	if err := outFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := errFile.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(outFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	errOut, err := os.ReadFile(errFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(out), string(errOut)
}

func executeCLI(t *testing.T, args []string, deps commandDeps, stdin io.Reader) cliResult {
	t.Helper()
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if args == nil {
		args = []string{}
	}
	var res cliResult
	res.stdout, res.stderr = captureStdio(t, func() {
		cmd := newRootCmd(deps, stdin)
		cmd.SetArgs(args)
		res.err = cmd.ExecuteContext(context.Background())
	})
	return res
}

// unusedDeps fails the test if a help/version/error path reaches the
// transport layer.
func unusedDeps(t *testing.T) commandDeps {
	t.Helper()
	return commandDeps{
		client: func(context.Context, clientOptions, io.Reader, io.Writer, *slog.Logger) error {
			t.Error("client transport called unexpectedly")
			return nil
		},
		server: func(context.Context, serverOptions, *slog.Logger) error {
			t.Error("server transport called unexpectedly")
			return nil
		},
	}
}

func TestClientFlagCompatibility(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want clientOptions
	}{
		{
			name: "positional URL",
			args: []string{"client", "quic://example.com"},
			want: clientOptions{url: "quic://example.com", kex: tlsKEXECDHE},
		},
		{
			name: "bind long",
			args: []string{"client", "--bind", "127.0.0.1:0", "quic://example.com"},
			want: clientOptions{url: "quic://example.com", bind: "127.0.0.1:0", kex: tlsKEXECDHE},
		},
		{
			name: "bind long with equals",
			args: []string{"client", "--bind=127.0.0.1:0", "quic://example.com"},
			want: clientOptions{url: "quic://example.com", bind: "127.0.0.1:0", kex: tlsKEXECDHE},
		},
		{
			name: "bind shorthand",
			args: []string{"client", "-b", "127.0.0.1:0", "quic://example.com"},
			want: clientOptions{url: "quic://example.com", bind: "127.0.0.1:0", kex: tlsKEXECDHE},
		},
		{
			name: "bind shorthand with equals",
			args: []string{"client", "-b=127.0.0.1:0", "quic://example.com"},
			want: clientOptions{url: "quic://example.com", bind: "127.0.0.1:0", kex: tlsKEXECDHE},
		},
		{
			name: "bind shorthand with attached value",
			args: []string{"client", "-b127.0.0.1:0", "quic://example.com"},
			want: clientOptions{url: "quic://example.com", bind: "127.0.0.1:0", kex: tlsKEXECDHE},
		},
		{
			name: "flags after positional argument",
			args: []string{"client", "quic://example.com", "--bind", "127.0.0.1:0"},
			want: clientOptions{url: "quic://example.com", bind: "127.0.0.1:0", kex: tlsKEXECDHE},
		},
		{
			name: "global flags before subcommand",
			args: []string{"--log-level", "info", "client", "quic://example.com"},
			want: clientOptions{url: "quic://example.com", kex: tlsKEXECDHE},
		},
		{
			name: "global flags after subcommand",
			args: []string{"client", "quic://example.com", "--log-level", "info"},
			want: clientOptions{url: "quic://example.com", kex: tlsKEXECDHE},
		},
		{
			name: "double dash terminates flag parsing",
			args: []string{"client", "--", "quic://example.com"},
			want: clientOptions{url: "quic://example.com", kex: tlsKEXECDHE},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got clientOptions
			called := false
			deps := commandDeps{
				client: func(ctx context.Context, opts clientOptions, stdin io.Reader, stdout io.Writer, logger *slog.Logger) error {
					called = true
					got = opts
					if logger == nil {
						t.Error("nil logger passed to client")
					}
					return nil
				},
				server: func(context.Context, serverOptions, *slog.Logger) error {
					t.Error("server transport called for client command")
					return nil
				},
			}
			res := executeCLI(t, tt.args, deps, nil)
			if res.err != nil {
				t.Fatalf("execute: %v", res.err)
			}
			if !called {
				t.Fatal("client transport was not called")
			}
			if got != tt.want {
				t.Fatalf("client options = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestServerFlagCompatibility(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want serverOptions
	}{
		{
			name: "defaults",
			args: []string{"server"},
			want: serverOptions{listen: "0.0.0.0:4433", kex: tlsKEXECDHE},
		},
		{
			name: "long flags",
			args: []string{"server", "--listen", "127.0.0.1:4444", "--proxy-to", "127.0.0.1:2222", "--conf", "/tmp/q.toml"},
			want: serverOptions{listen: "127.0.0.1:4444", proxyTo: "127.0.0.1:2222", conf: "/tmp/q.toml", kex: tlsKEXECDHE},
		},
		{
			name: "short flags",
			args: []string{"server", "-l", "127.0.0.1:4444", "-p", "127.0.0.1:2222", "-F", "/tmp/q.toml"},
			want: serverOptions{listen: "127.0.0.1:4444", proxyTo: "127.0.0.1:2222", conf: "/tmp/q.toml", kex: tlsKEXECDHE},
		},
		{
			name: "short flags with equals",
			args: []string{"server", "-l=127.0.0.1:4444", "-p=127.0.0.1:2222", "-F=/tmp/q.toml"},
			want: serverOptions{listen: "127.0.0.1:4444", proxyTo: "127.0.0.1:2222", conf: "/tmp/q.toml", kex: tlsKEXECDHE},
		},
		{
			name: "short flags with attached values",
			args: []string{"server", "-l127.0.0.1:4444", "-p127.0.0.1:2222", "-F/tmp/q.toml"},
			want: serverOptions{listen: "127.0.0.1:4444", proxyTo: "127.0.0.1:2222", conf: "/tmp/q.toml", kex: tlsKEXECDHE},
		},
		{
			name: "global flags between subcommand and flags",
			args: []string{"server", "--log", "/tmp/log", "-l", "127.0.0.1:4444"},
			want: serverOptions{listen: "127.0.0.1:4444", kex: tlsKEXECDHE},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got serverOptions
			called := false
			deps := commandDeps{
				client: func(context.Context, clientOptions, io.Reader, io.Writer, *slog.Logger) error {
					t.Error("client transport called for server command")
					return nil
				},
				server: func(ctx context.Context, opts serverOptions, logger *slog.Logger) error {
					called = true
					got = opts
					if logger == nil {
						t.Error("nil logger passed to server")
					}
					return nil
				},
			}
			res := executeCLI(t, tt.args, deps, nil)
			if res.err != nil {
				t.Fatalf("execute: %v", res.err)
			}
			if !called {
				t.Fatal("server transport was not called")
			}
			if got != tt.want {
				t.Fatalf("server options = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestVersionSpellings(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"-v"}, {"version"}} {
		res := executeCLI(t, args, unusedDeps(t), nil)
		if res.err != nil {
			t.Fatalf("%q: %v", args, res.err)
		}
		if res.stdout != "quicssh-go version 0.1.0\n" {
			t.Fatalf("%q stdout = %q", args, res.stdout)
		}
		if res.stderr != "" {
			t.Fatalf("%q stderr = %q", args, res.stderr)
		}
	}
}

func TestHelpSpellings(t *testing.T) {
	tests := [][]string{
		nil, // no subcommand: Cobra shows help and exits successfully
		{"-h"},
		{"--help"},
		{"help"},
		{"help", "client"},
		{"help", "server"},
		{"client", "--help"},
		{"server", "-h"},
	}
	for _, args := range tests {
		res := executeCLI(t, args, unusedDeps(t), nil)
		if res.err != nil {
			t.Fatalf("%q: %v", args, res.err)
		}
		if !strings.Contains(res.stdout, "Usage:") {
			t.Fatalf("%q stdout does not contain usage:\n%s", args, res.stdout)
		}
		if res.stderr != "" {
			t.Fatalf("%q stderr = %q", args, res.stderr)
		}
	}
}

func TestHelpAdvertisesCompletionCommand(t *testing.T) {
	res := executeCLI(t, []string{"--help"}, unusedDeps(t), nil)
	if res.err != nil {
		t.Fatal(res.err)
	}
	if !strings.Contains(res.stdout, "completion") {
		t.Fatalf("help output does not advertise the completion command:\n%s", res.stdout)
	}
	if !strings.Contains(res.stdout, "-v, --version") {
		t.Fatalf("help output does not use Cobra's default version flag:\n%s", res.stdout)
	}
}

func TestCompletionCommandGeneratesScripts(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		res := executeCLI(t, []string{"completion", shell}, unusedDeps(t), nil)
		if res.err != nil {
			t.Fatalf("completion %s: %v", shell, res.err)
		}
		if res.stdout == "" {
			t.Fatalf("completion %s produced no script", shell)
		}
		if res.stderr != "" {
			t.Fatalf("completion %s stderr = %q", shell, res.stderr)
		}
	}
}

func TestCLIErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "unknown subcommand", args: []string{"bogus"}},
		{name: "client without URL", args: []string{"client"}},
		{name: "client with two URLs", args: []string{"client", "quic://a", "quic://b"}},
		{name: "unknown client flag", args: []string{"client", "--nope", "quic://a"}},
		{name: "unknown server flag", args: []string{"server", "--nope"}},
		{name: "legacy single-dash long client flag", args: []string{"client", "-bind", "127.0.0.1:0", "quic://a"}},
		{name: "legacy single-dash long server flag", args: []string{"server", "-listen", "127.0.0.1:0"}},
		{name: "legacy single-dash long conf flag", args: []string{"server", "-conf", "/tmp/q.toml"}},
		{name: "invalid log level", args: []string{"client", "--log-level", "nope", "quic://a"}},
		{name: "invalid log level after flags", args: []string{"server", "-l", "127.0.0.1:0", "--log-level=verbose"}},
		{name: "missing global flag value", args: []string{"--log-level"}},
		{name: "legacy version flag", args: []string{"-V"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := executeCLI(t, tt.args, unusedDeps(t), nil)
			if res.err == nil {
				t.Fatalf("expected an error for %q", tt.args)
			}
			if res.stdout != "" {
				t.Fatalf("error paths must not write to stdout, got %q", res.stdout)
			}
			if !strings.Contains(res.stderr, "Error:") {
				t.Fatalf("Cobra error output missing from stderr: %q", res.stderr)
			}
		})
	}
}

func TestClientStdoutCarriesOnlyProxyData(t *testing.T) {
	deps := commandDeps{
		client: func(ctx context.Context, opts clientOptions, stdin io.Reader, out io.Writer, logger *slog.Logger) error {
			logger.Info("diagnostic from transport")
			_, err := io.WriteString(out, "SSH-DATA")
			return err
		},
		server: func(context.Context, serverOptions, *slog.Logger) error { return nil },
	}
	res := executeCLI(t, []string{"client", "--log-level", "info", "quic://host"}, deps, nil)
	if res.err != nil {
		t.Fatal(res.err)
	}
	if res.stdout != "SSH-DATA" {
		t.Fatalf("stdout = %q, want only SSH data", res.stdout)
	}
	if !strings.Contains(res.stderr, "diagnostic from transport") {
		t.Fatalf("diagnostics missing from stderr: %q", res.stderr)
	}
}

func TestClientReceivesProvidedStreams(t *testing.T) {
	stdin := strings.NewReader("hello over stdin")
	var gotStdin io.Reader
	deps := commandDeps{
		client: func(ctx context.Context, opts clientOptions, in io.Reader, out io.Writer, logger *slog.Logger) error {
			gotStdin = in
			return nil
		},
		server: func(context.Context, serverOptions, *slog.Logger) error { return nil },
	}
	if res := executeCLI(t, []string{"client", "quic://host"}, deps, stdin); res.err != nil {
		t.Fatal(res.err)
	}
	data, err := io.ReadAll(gotStdin)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello over stdin" {
		t.Fatalf("client got stdin %q", data)
	}
}

func TestLogFileIsAppendedAndReused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quicssh.log")
	for i := 0; i < 2; i++ {
		deps := commandDeps{
			client: func(ctx context.Context, opts clientOptions, stdin io.Reader, out io.Writer, logger *slog.Logger) error {
				logger.Info("per-run diagnostic")
				return nil
			},
			server: func(context.Context, serverOptions, *slog.Logger) error { return nil },
		}
		res := executeCLI(t, []string{"--log", path, "--log-level", "info", "client", "quic://host"}, deps, nil)
		if res.err != nil {
			t.Fatal(res.err)
		}
		if res.stderr != "" {
			t.Fatalf("diagnostics leaked to stderr with --log: %q", res.stderr)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "per-run diagnostic"); got != 2 {
		t.Fatalf("log file contains %d diagnostics, want 2:\n%s", got, data)
	}
}

func TestLoggerLevels(t *testing.T) {
	tests := []struct {
		name      string
		level     string
		wantDebug bool
		wantInfo  bool
		wantWarn  bool
	}{
		{name: "default error", level: "", wantDebug: false, wantInfo: false, wantWarn: false},
		{name: "error", level: "error"},
		{name: "warn", level: "warn", wantWarn: true},
		{name: "warning alias", level: "warning", wantWarn: true},
		{name: "info", level: "info", wantInfo: true, wantWarn: true},
		{name: "debug", level: "debug", wantDebug: true, wantInfo: true, wantWarn: true},
		{name: "trace alias", level: "trace", wantDebug: true, wantInfo: true, wantWarn: true},
		{name: "case insensitive", level: "WARN", wantWarn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger, closeLog, err := newLogger("", tt.level, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			defer closeLog()
			ctx := context.Background()
			if got := logger.Enabled(ctx, slog.LevelDebug); got != tt.wantDebug {
				t.Fatalf("debug enabled = %v, want %v", got, tt.wantDebug)
			}
			if got := logger.Enabled(ctx, slog.LevelInfo); got != tt.wantInfo {
				t.Fatalf("info enabled = %v, want %v", got, tt.wantInfo)
			}
			if got := logger.Enabled(ctx, slog.LevelWarn); got != tt.wantWarn {
				t.Fatalf("warn enabled = %v, want %v", got, tt.wantWarn)
			}
		})
	}
}

func TestLoggerIsNotInstalledGlobally(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	var global bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&global, nil)))

	deps := commandDeps{
		client: func(ctx context.Context, opts clientOptions, stdin io.Reader, out io.Writer, logger *slog.Logger) error {
			if logger == slog.Default() {
				t.Error("transport received the process-wide default logger")
			}
			logger.Info("per-run only")
			return nil
		},
		server: func(context.Context, serverOptions, *slog.Logger) error { return nil },
	}
	res := executeCLI(t, []string{"client", "--log-level", "info", "quic://host"}, deps, nil)
	if res.err != nil {
		t.Fatal(res.err)
	}
	if global.Len() != 0 {
		t.Fatalf("per-run logger wrote through slog.SetDefault: %q", global.String())
	}
}

func TestRunWithDepsExitCodesAndErrorOutput(t *testing.T) {
	deps := commandDeps{
		client: func(context.Context, clientOptions, io.Reader, io.Writer, *slog.Logger) error {
			return errors.New("boom")
		},
		server: func(context.Context, serverOptions, *slog.Logger) error { return nil },
	}

	run := func(args []string) (code int, stdout, stderr string) {
		stdout, stderr = captureStdio(t, func() {
			code = runWithDeps(args, strings.NewReader(""), deps)
		})
		return code, stdout, stderr
	}

	code, stdout, stderr := run([]string{"client", "quic://host"})
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "Error: boom") {
		t.Fatalf("stderr missing Cobra error: %q", stderr)
	}
	if strings.Count(stderr, "Error: boom") != 1 {
		t.Fatalf("error printed more than once: %q", stderr)
	}
	if !strings.Contains(stderr, "Usage:") {
		t.Fatalf("stderr missing Cobra usage: %q", stderr)
	}

	code, stdout, stderr = run(nil)
	if code != 0 {
		t.Fatalf("no-subcommand exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout, "Usage:") {
		t.Fatalf("no-subcommand stdout missing help: %q", stdout)
	}
	if stderr != "" {
		t.Fatalf("no-subcommand stderr = %q, want empty", stderr)
	}

	code, stdout, stderr = run([]string{"servr"})
	if code != 1 {
		t.Fatalf("unknown-command exit code = %d, want 1", code)
	}
	if stdout != "" {
		t.Fatalf("unknown-command stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, `Error: unknown command "servr"`) {
		t.Fatalf("unknown-command stderr missing Cobra error: %q", stderr)
	}
	if !strings.Contains(stderr, "Did you mean this?") || !strings.Contains(stderr, "server") {
		t.Fatalf("unknown-command stderr missing suggestion: %q", stderr)
	}

	for _, args := range [][]string{{"--help"}, {"--version"}, {"-v"}, {"version"}} {
		code, _, stderr = run(args)
		if code != 0 {
			t.Fatalf("%q exit code = %d, want 0 (stderr %q)", args, code, stderr)
		}
		if stderr != "" {
			t.Fatalf("%q stderr = %q, want empty", args, stderr)
		}
	}
}

func TestFlagValueMatchingSubcommandIsNotParsedAsCommand(t *testing.T) {
	t.Chdir(t.TempDir())
	var got clientOptions
	deps := commandDeps{
		client: func(ctx context.Context, opts clientOptions, stdin io.Reader, out io.Writer, logger *slog.Logger) error {
			got = opts
			logger.Info("logged")
			return nil
		},
		server: func(context.Context, serverOptions, *slog.Logger) error {
			t.Error("server transport called; flag value was parsed as a subcommand")
			return nil
		},
	}
	res := executeCLI(t, []string{"--log", "server", "--log-level", "info", "client", "quic://host"}, deps, nil)
	if res.err != nil {
		t.Fatal(res.err)
	}
	if got.url != "quic://host" {
		t.Fatalf("client URL = %q", got.url)
	}
	data, err := os.ReadFile("server")
	if err != nil {
		t.Fatalf("--log value was not used as a file name: %v", err)
	}
	if !strings.Contains(string(data), "logged") {
		t.Fatalf("log file does not contain the diagnostic: %q", data)
	}
}

func TestTLSKEXFlag(t *testing.T) {
	for _, command := range []string{"client", "server"} {
		t.Run(command, func(t *testing.T) {
			args := []string{command}
			if command == "client" {
				args = append(args, "quic://example.com")
			}
			for _, tc := range []struct {
				value string
				want  tlsKEX
			}{
				{"auto", tlsKEXAuto},
				{"ecdhe", tlsKEXECDHE},
				{"mlkem", tlsKEXMLKEM},
			} {
				var got tlsKEX
				deps := commandDeps{
					client: func(_ context.Context, opts clientOptions, _ io.Reader, _ io.Writer, _ *slog.Logger) error {
						got = opts.kex
						return nil
					},
					server: func(_ context.Context, opts serverOptions, _ *slog.Logger) error {
						got = opts.kex
						return nil
					},
				}
				if result := executeCLI(t, append(args, "--tls-kex="+tc.value), deps, nil); result.err != nil {
					t.Errorf("%s: %v", tc.value, result.err)
				} else if got != tc.want {
					t.Errorf("%s: got mode %v, want %v", tc.value, got, tc.want)
				}
			}
			for _, mode := range []string{"ecdsa", ""} {
				result := executeCLI(t, append(args, "--tls-kex="+mode), unusedDeps(t), nil)
				if result.err == nil || !strings.Contains(result.err.Error(), "expected auto, ecdhe, or mlkem") {
					t.Errorf("invalid mode %q: got %v", mode, result.err)
				}
			}
		})
	}
}
