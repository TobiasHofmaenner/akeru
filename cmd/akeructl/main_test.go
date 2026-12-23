package main

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type result struct {
	code           int
	stdout, stderr string
}

// akeructl runs a command inside the test. The integration tests in cmd/akeru run the real program.
func akeructl(t *testing.T, args ...string) result {
	t.Helper()
	var stdout, stderr strings.Builder
	c := &console{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
		protect: func() error { return errors.New("not in a test\nsecond line") },
	}
	code := run(t.Context(), c, args)
	return result{code, stdout.String(), stderr.String()}
}

// completed returns a directory from init, with a cluster.json like the one in section 8.1 of the design.
func completed(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "akeru")
	if r := akeructl(t, "init", "--dir", dir, "--key-id", "0123456789abcdef", "--server-name", "keys.example.onion"); r.code != exitOK {
		t.Fatal(r.stderr)
	}
	writeFile(t, filepath.Join(dir, config.ClusterFile), must(os.ReadFile("../../internal/config/testdata/cluster.json")))
	return dir
}

func writeFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCommandLine(t *testing.T) {
	dir := completed(t)
	tests := []struct {
		args string
		code int
		want string // on standard error, or on standard output with exit code 0
	}{
		{"", exitUsage, "Usage:"},
		{"--help", exitOK, "Which one?"},
		{"serve", exitUsage, `unknown command "serve"`},
		{"key", exitUsage, `unknown command "key"`},
		{"key print", exitUsage, `unknown command "key print"`},
		{"key generate --help", exitOK, "Usage: akeructl key generate"},
		{"key generate now", exitUsage, `unexpected argument "now"`},
		{"init --help", exitOK, "-server-name"},
		{"init --key-id 0123456789abcdef --server-name keys.example.onion", exitUsage, "--dir is required"},
		{"init --dir x --server-name keys.example.onion", exitUsage, "--key-id is required"},
		{"init --dir x --key-id 0123 --server-name keys.example.onion", exitUsage, "a key ID has 16 hexadecimal digits"},
		{"init --dir x --key-id 0123456789abcdef", exitUsage, "--server-name"},
		{"init --dir x --key-id 0123456789abcdef --server-name keys.example.onion.", exitUsage, "final dot"},
		{"cert issue --help", exitOK, "admin|alarm"},
		{"cert issue --dir x", exitUsage, "kind of the certificate is missing"},
		{"cert issue root --dir x", exitUsage, `unknown kind "root"`},
		{"cert issue peer", exitUsage, "--dir is required"},
		{"cert issue peer --dir x --name y", exitUsage, "only for admin and alarm"},
		{"cert issue admin --dir x", exitUsage, "--name is required"},
		{"talos config", exitUsage, "--dir is required"},
		{"check --help", exitOK, "-key"},
		{"status --dir " + dir + " now", exitUsage, `unexpected argument "now"`},
		{"unlock --dir x --wait 5", exitUsage, "invalid value"},
		{"unlock --dir x --wait -5m", exitUsage, "negative"},
		{"unlock --dir x --key AKERU", exitUsage, "not defined"},
		{"lock --help", exitOK, "-wait"},
		{"lock --dir " + dir + "/missing", exitError, "no such file"},
		{"rescue --dir " + dir + "/missing", exitError, "no such file"},
	}
	for _, tt := range tests {
		t.Run(tt.args, func(t *testing.T) {
			r := akeructl(t, strings.Fields(tt.args)...)
			out := r.stderr
			if tt.code == exitOK {
				out = r.stdout
			}
			if r.code != tt.code || !strings.Contains(out, tt.want) {
				t.Errorf("got %+v, want exit code %d and %q", r, tt.code, tt.want)
			}
			if tt.code != exitOK && r.stdout != "" {
				t.Errorf("an error was printed to standard output: %q", r.stdout)
			}
		})
	}
	if _, err := os.Stat("x"); err == nil {
		t.Error("a refused command created a directory")
	}
}

func TestKeyGenerate(t *testing.T) {
	r := akeructl(t, "key", "generate")
	if r.code != exitOK {
		t.Fatal(r.stderr)
	}
	key, err := masterkey.Parse([]byte(r.stdout))
	if err != nil {
		t.Fatalf("standard output is not a key: %v", err)
	}
	if want := "key ID: " + key.ID().String() + "\n"; !strings.HasSuffix(r.stderr, want) {
		t.Errorf("standard error is %q, want %q at the end", r.stderr, want)
	}
	if !strings.Contains(r.stderr, "warning: the memory of this program is not fully protected: not in a test; second line\n") {
		t.Errorf("the warning is missing: %q", r.stderr)
	}
	if again := akeructl(t, "key", "generate"); again.stdout == r.stdout {
		t.Error("the same key twice")
	}
}

type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestKeyGenerateFails(t *testing.T) {
	var stderr strings.Builder
	c := &console{stdout: brokenPipe{}, stderr: &stderr, protect: func() error { return nil }}
	if code := run(t.Context(), c, []string{"key", "generate"}); code != exitError || strings.Contains(stderr.String(), "key ID") {
		t.Errorf("exit code %d, output %q", code, &stderr)
	}
}

func TestInit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "akeru")
	args := []string{"init", "--dir", dir, "--key-id", "0123456789abcdef", "--server-name", "keys.example.onion"}
	if r := akeructl(t, args...); r.code != exitOK {
		t.Fatal(r.stderr)
	}
	modes := map[string]os.FileMode{
		config.ClusterFile: publicFile, config.CACert: publicFile, config.CAKey: privateFile, config.PeerCert: publicFile,
		config.PeerKey: privateFile, config.RescueCert: publicFile, config.RescueKey: privateFile, config.ClientCert: publicFile,
		config.ClientKey: privateFile,
	}
	entries := must(os.ReadDir(dir))
	if len(entries) != len(modes) {
		t.Errorf("got %v", entries)
	}
	for _, e := range entries {
		// The umask of the user can only take away permissions of the public files.
		if got := must(e.Info()).Mode(); got&^modes[e.Name()] != 0 {
			t.Errorf("%s has mode %s", e.Name(), got)
		}
	}
	for cert, key := range map[string]string{
		config.PeerCert: config.PeerKey, config.RescueCert: config.RescueKey, config.ClientCert: config.ClientKey,
	} {
		if _, err := pki.Open(dir, cert, key, "keys.example.onion", time.Now); err != nil {
			t.Error(err)
		}
	}

	// Not valid before the operator has completed it, and every gap is named.
	if r := akeructl(t, "status", "--dir", dir); r.code != exitError || !strings.Contains(r.stderr, "uuid is missing") ||
		!strings.Contains(r.stderr, "rescueAddresses is empty") {
		t.Errorf("got %+v", r)
	}
	name := filepath.Join(dir, config.ClusterFile)
	content := map[string]any{}
	if err := json.Unmarshal(must(os.ReadFile(name)), &content); err != nil {
		t.Fatal(err)
	}
	content["rescueAddresses"] = []string{"192.0.2.50"}
	content["nodes"].([]any)[0] = map[string]any{
		"name": "node-1", "uuid": "8f1c6d6e-0000-4000-8000-000000000001", "addresses": []string{"192.0.2.11"},
	}
	writeFile(t, name, must(json.Marshal(content)))
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.KeyID.String() != "0123456789abcdef" || cfg.ServerName != "keys.example.onion" || len(cfg.Clients) != 1 ||
		cfg.Clients[0].Role != config.RoleAdmin {
		t.Errorf("got %+v", cfg)
	}
}

// Another name than one in .onion is possible, but the reason is easy to miss, and changing it later is a lot of work.
func TestServerNameWarning(t *testing.T) {
	for name, want := range map[string]bool{"keys.example.onion": false, "keys.example.com": true, "onion.example": true} {
		dir := filepath.Join(t.TempDir(), "akeru")
		r := akeructl(t, "init", "--dir", dir, "--key-id", "0123456789abcdef", "--server-name", name)
		if got := strings.Contains(r.stderr, "warning: the server name "+name+" does not end in .onion"); r.code != exitOK || got != want {
			t.Errorf("init with %s: got %+v", name, r)
		}
		cluster := must(os.ReadFile("../../internal/config/testdata/cluster.json"))
		writeFile(t, filepath.Join(dir, config.ClusterFile), bytes.Replace(cluster, []byte("keys.example.onion"), []byte(name), 1))
		ctx, cancel := context.WithCancel(t.Context())
		cancel() // the instances in the file do not exist
		var stdout strings.Builder
		run(ctx, &console{stdout: &stdout, stderr: new(strings.Builder)}, []string{"check", "--dir", dir})
		if got := strings.Contains(stdout.String(), "note  the server name "+name); got != want {
			t.Errorf("check with %s: got %s", name, &stdout)
		}
	}
}

func TestFilesAreNeverOverwritten(t *testing.T) {
	for _, existing := range []string{config.CACert, config.ClientKey, config.ClusterFile} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, existing), []byte("precious"))
		r := akeructl(t, "init", "--dir", dir, "--key-id", "0123456789abcdef", "--server-name", "keys.example.onion")
		if r.code != exitError || !strings.Contains(r.stderr, existing) {
			t.Errorf("%s: got %+v", existing, r)
		}
		if entries := must(os.ReadDir(dir)); len(entries) != 1 {
			t.Errorf("%s: a failed init left %v", existing, entries)
		}
		if got := must(os.ReadFile(filepath.Join(dir, existing))); string(got) != "precious" {
			t.Errorf("%s was changed to %q", existing, got)
		}
	}
	dir := completed(t)
	for _, args := range [][]string{{"peer"}, {"rescue"}, {"admin", "--name", "operator-2"}} {
		if r := akeructl(t, append([]string{"cert", "issue", "--dir", dir}, args...)...); r.code == exitOK {
			t.Errorf("%v: a certificate was overwritten", args)
		}
	}
}

func TestCertIssue(t *testing.T) {
	dir := completed(t)
	for kind, files := range map[string][2]string{
		"peer":   {config.PeerCert, config.PeerKey},
		"rescue": {config.RescueCert, config.RescueKey},
	} {
		old := must(os.ReadFile(filepath.Join(dir, files[0])))
		for _, name := range files {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
		if r := akeructl(t, "cert", "issue", kind, "--dir", dir); r.code != exitOK {
			t.Fatal(r.stderr)
		}
		must(pki.Open(dir, files[0], files[1], "keys.example.onion", time.Now))
		if bytes.Equal(old, must(os.ReadFile(filepath.Join(dir, files[0])))) {
			t.Errorf("%s: the same certificate", kind)
		}
	}

	for _, role := range []string{"admin", "alarm"} {
		dir := filepath.Join(t.TempDir(), role)
		r := akeructl(t, "cert", "issue", role, "--name", "somebody", "--dir", dir)
		if r.code != exitOK {
			t.Fatal(r.stderr)
		}
		// Standard output is exactly one entry for cluster.json.
		var entry config.Client
		if err := json.Unmarshal([]byte(r.stdout), &entry, json.RejectUnknownMembers(true)); err != nil {
			t.Fatal(err)
		}
		if entry.Name != "somebody" || string(entry.Role) != role || entry.Fingerprint == (config.Fingerprint{}) {
			t.Errorf("got %+v", entry)
		}
	}
}

func TestCertIssueNeedsAuthority(t *testing.T) {
	dir := completed(t)
	if err := os.Remove(filepath.Join(dir, config.CAKey)); err != nil {
		t.Fatal(err)
	}
	if r := akeructl(t, "cert", "issue", "peer", "--dir", dir); r.code != exitError || !strings.Contains(r.stderr, config.CAKey) {
		t.Errorf("got %+v", r)
	}
}

// The complete example in docs/talos.md is the output for the example of the design.
func TestTalosConfigIsDocumented(t *testing.T) {
	doc := string(must(os.ReadFile("../../docs/talos.md")))
	_, doc, _ = strings.Cut(doc, "```yaml\n")
	want, _, ok := strings.Cut(doc, "```")
	if !ok {
		t.Fatal("docs/talos.md has no example")
	}
	dir := completed(t)
	ca := string(must(os.ReadFile(filepath.Join(dir, config.CACert))))
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(ca, "-----BEGIN CERTIFICATE-----\n"), "-----END CERTIFICATE-----\n"))
	want = strings.Replace(want, "...", strings.ReplaceAll(body, "\n", "\n  "), 1)

	r := akeructl(t, "talos", "config", "--dir", dir)
	if r.code != exitOK || r.stdout != want {
		t.Errorf("got %d %s\n%s\nwant\n%s", r.code, r.stderr, r.stdout, want)
	}
}

func TestTalosConfig(t *testing.T) {
	dir := completed(t)
	name := filepath.Join(dir, config.ClusterFile)
	writeFile(t, name, bytes.Replace(must(os.ReadFile(name)), []byte(`"192.0.2.50"`), []byte(`"192.0.2.50", "2001:db8::"`), 1))
	ca := filepath.Join(dir, config.CACert)
	writeFile(t, ca, slices.Repeat(must(os.ReadFile(ca)), 2))
	r := akeructl(t, "talos", "config", "--dir", dir)
	if r.code != exitOK || !strings.Contains(r.stdout, "\nname: \"2001:db8::\"\n") {
		t.Errorf("the IPv6 address is not quoted: %+v", r)
	}
	if n := strings.Count(r.stdout, "\n  -----END CERTIFICATE-----\n"); n != 2 {
		t.Errorf("%d authorities, want 2", n)
	}

	writeFile(t, ca, nil)
	if r := akeructl(t, "talos", "config", "--dir", dir); r.code != exitError || r.stdout != "" {
		t.Errorf("an empty ca.crt was accepted: %+v", r)
	}
}

func TestExpiredCertificate(t *testing.T) {
	dir := completed(t)
	past := time.Now().Add(-400 * 24 * time.Hour)
	cert, key, _, err := pki.NewClient("operator", past)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, config.ClientCert), cert)
	writeFile(t, filepath.Join(dir, config.ClientKey), key)
	for _, command := range []string{"status", "unlock", "lock", "rescue"} {
		if r := akeructl(t, command, "--dir", dir); r.code != exitError || !strings.Contains(r.stderr, "client.crt has expired on") {
			t.Errorf("%s: got %+v", command, r)
		}
	}

	// The authority can be gone, and no instance can take a new cluster.json. The nodes have to come up all the same.
	r := akeructl(t, "rescue", "--dir", dir)
	if !strings.Contains(r.stderr, "cert issue admin --name operator-2 --dir "+dir) {
		t.Fatalf("no way out is shown: %s", r.stderr)
	}
	for _, name := range []string{config.CAKey, config.ClientCert, config.ClientKey} {
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(t.TempDir(), name)); err != nil {
			t.Fatal(err)
		}
	}
	if r := akeructl(t, "cert", "issue", "admin", "--name", "operator-2", "--dir", dir); r.code != exitOK {
		t.Fatal(r.stderr)
	}
	// The next obstacle is that this machine has no rescue address.
	if r := akeructl(t, "rescue", "--dir", dir); r.code != exitError || !strings.Contains(r.stderr, "is not assigned to this machine") {
		t.Errorf("got %+v", r)
	}
}

func TestCheckExpiry(t *testing.T) {
	for left, ok := range map[time.Duration]bool{
		-time.Second: false, time.Hour: false, renewBefore - time.Hour: false, renewBefore + time.Hour: true,
	} {
		if err := checkExpiry(time.Now().Add(left)); (err == nil) != ok {
			t.Errorf("%s left: %v", left, err)
		}
	}
}

func TestInterruptWhileReadingTheKey(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &console{stdin: r, stderr: new(strings.Builder), protect: func() error { return nil }}
	if _, err := c.readKey(ctx, masterkey.ID{}); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}
