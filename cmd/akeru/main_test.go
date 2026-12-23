package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
)

func TestCommandLine(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
		out  string
		err  string
	}{
		{"nothing", nil, exitUsage, "", "Usage:"},
		{"help", []string{"--help"}, exitOK, "Usage:", ""},
		{"version", []string{"version"}, exitOK, "dev\n", ""},
		{"version with an argument", []string{"version", "x"}, exitUsage, "", "unknown command or argument"},
		{"unknown command", []string{"rescue"}, exitUsage, "", "unknown command or argument"},
		{"serve help", []string{"serve", "--help"}, exitOK, "", "-dir"},
		{"serve without a directory", []string{"serve"}, exitUsage, "", "needs --dir"},
		{"serve with more arguments", []string{"serve", "--dir=x", "y"}, exitUsage, "", "no other arguments"},
		{"serve with an unknown flag", []string{"serve", "--key=x"}, exitUsage, "", "not defined"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			if code := run(t.Context(), tt.args, &stdout, &stderr); code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			if !strings.Contains(stdout.String(), tt.out) || !strings.Contains(stderr.String(), tt.err) {
				t.Errorf("stdout %q, stderr %q, want %q and %q", stdout.String(), stderr.String(), tt.out, tt.err)
			}
		})
	}
}

// serverDir returns the files of an instance and the authority, with certificates for certName.
func serverDir(t *testing.T, certName string) string {
	t.Helper()
	dir := t.TempDir()
	ca, caKey, err := pki.NewCA(certName, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leaf, leafKey, err := pki.Issue(ca, caKey, pki.KindPeer, certName, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		config.CACert: ca, config.CAKey: caKey, config.PeerCert: leaf, config.PeerKey: leafKey,
		config.ClusterFile: []byte(`{
			"keyID": "0123456789abcdef", "serverName": "keys.example.onion", "ports": {"kms": 4050, "control": 4051, "metrics": 4052},
			"nodes": [{"name": "node-1", "uuid": "8f1c6d6e-0000-4000-8000-000000000001", "addresses": ["192.0.2.11"]}],
			"rescueAddresses": ["192.0.2.50"], "clients": []
		}`),
	} {
		write(t, filepath.Join(dir, name), data)
	}
	return dir
}

func TestServeRefusesToStart(t *testing.T) {
	good := serverDir(t, "keys.example.onion")
	self, other := netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.12")
	tests := []struct {
		name  string
		dir   string
		local netip.Addr
		want  string
	}{
		{"no files", t.TempDir(), self, "cluster.json"},
		{"node is not listed", good, other, "no node in the configuration"},
		{"certificate for another name", serverDir(t, "other.example"), self, "keys.example.onion"},
		{"address of another machine", good, self, "open the metrics port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := serve(t.Context(), tt.dir, []netip.Addr{tt.local}, slog.New(slog.DiscardHandler), nothingDropped)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want %q", err, tt.want)
			}
		})
	}
}

// A renewed certificate is used without a restart. Broken files are reported and change nothing.
func TestReload(t *testing.T) {
	dir := serverDir(t, "keys.example.onion")
	store := must(pki.Open(dir, config.PeerCert, config.PeerKey, "keys.example.onion", time.Now))
	before := store.Expiry()[config.PeerCert]
	ctx, cancel := context.WithCancel(t.Context())
	var log output
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		repeat(ctx, time.Millisecond, func() { reload(store, slog.New(slog.NewJSONHandler(&log, nil))) })
	}()

	write(t, filepath.Join(dir, config.PeerCert), nil)
	eventually(t, "the broken file is reported", func() bool { return strings.Contains(log.String(), "previous ones stay in use") })
	if got := store.Expiry()[config.PeerCert]; got != before {
		t.Errorf("a broken file changed the certificate, it ends at %s", got)
	}
	ca, caKey := must(os.ReadFile(filepath.Join(dir, config.CACert))), must(os.ReadFile(filepath.Join(dir, config.CAKey)))
	cert, key, err := pki.Issue(ca, caKey, pki.KindPeer, "keys.example.onion", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, config.PeerCert), cert)
	write(t, filepath.Join(dir, config.PeerKey), key)
	eventually(t, "the new certificate is used", func() bool { return store.Expiry()[config.PeerCert].After(before) })
	cancel()
	<-ended
}

// The helpers below are used by all tests of this package.

func nothingDropped() uint64 { return 0 }

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// output collects what a program or an instance writes.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// eventually waits until the condition is true. The time is far above what the design permits, for slow machines. Tests of
// a limit measure it themselves.
func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); !condition(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timeout: %s", what)
		}
	}
}

func write(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
