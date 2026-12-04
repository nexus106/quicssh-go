package main

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeServerConf(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "quicssh.toml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadServerConfigTargetPrecedence(t *testing.T) {
	both := writeServerConf(t, `
[proxy]
default = "127.0.0.1:3333"
"example.com" = "127.0.0.1:2222"
`)
	withoutDefault := writeServerConf(t, `
[proxy]
"example.com" = "127.0.0.1:2222"
`)

	tests := []struct {
		name       string
		opts       serverOptions
		wantTarget string
		wantMap    map[string]string
	}{
		{
			name:       "built-in fallback",
			opts:       serverOptions{},
			wantTarget: "127.0.0.1:22",
			wantMap:    map[string]string{},
		},
		{
			name:       "proxy-to overrides built-in fallback",
			opts:       serverOptions{proxyTo: "127.0.0.1:2222"},
			wantTarget: "127.0.0.1:2222",
			wantMap:    map[string]string{},
		},
		{
			name:       "TOML default beats proxy-to",
			opts:       serverOptions{proxyTo: "127.0.0.1:2222", conf: both},
			wantTarget: "127.0.0.1:3333",
			wantMap:    map[string]string{"default": "127.0.0.1:3333", "example.com": "127.0.0.1:2222"},
		},
		{
			name:       "TOML without default leaves proxy-to in charge",
			opts:       serverOptions{proxyTo: "127.0.0.1:2222", conf: withoutDefault},
			wantTarget: "127.0.0.1:2222",
			wantMap:    map[string]string{"example.com": "127.0.0.1:2222"},
		},
		{
			name:       "TOML default used without proxy-to",
			opts:       serverOptions{conf: both},
			wantTarget: "127.0.0.1:3333",
			wantMap:    map[string]string{"default": "127.0.0.1:3333", "example.com": "127.0.0.1:2222"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target, proxyMap, err := loadServerConfig(discardLogger(), tt.opts)
			if err != nil {
				t.Fatalf("loadServerConfig: %v", err)
			}
			if target != tt.wantTarget {
				t.Fatalf("target = %q, want %q", target, tt.wantTarget)
			}
			if !maps.Equal(proxyMap, tt.wantMap) {
				t.Fatalf("proxy map = %v, want %v", proxyMap, tt.wantMap)
			}
		})
	}
}

func TestLoadServerConfigRejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name    string
		opts    serverOptions
		wantSub string
	}{
		{
			name:    "unreadable conf",
			opts:    serverOptions{conf: filepath.Join(t.TempDir(), "missing.toml")},
			wantSub: "read conf",
		},
		{
			name:    "malformed TOML",
			opts:    serverOptions{conf: writeServerConf(t, "[proxy\n")},
			wantSub: "parse conf",
		},
		{
			name:    "invalid SNI target",
			opts:    serverOptions{conf: writeServerConf(t, "[proxy]\n\"example.com\" = \"nope\"\n")},
			wantSub: `proxy target for "example.com"`,
		},
		{
			name:    "invalid TOML default target",
			opts:    serverOptions{conf: writeServerConf(t, "[proxy]\ndefault = \"nope\"\n")},
			wantSub: `proxy target for "default"`,
		},
		{
			name:    "invalid proxy-to",
			opts:    serverOptions{proxyTo: "nope"},
			wantSub: "invalid proxy target",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := loadServerConfig(discardLogger(), tt.opts)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Fatalf("error = %q, want it to contain %q", err, tt.wantSub)
			}
		})
	}
}
