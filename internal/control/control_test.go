package control

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

const (
	serverName = "keys.example.onion"
	version    = "v1.2.3"
	loopback   = "127.0.0.1"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func testKey() masterkey.Key {
	return must(masterkey.New([]byte(strings.Repeat("k", masterkey.Size))))
}

func otherKey() masterkey.Key {
	return must(masterkey.New([]byte(strings.Repeat("x", masterkey.Size))))
}

// holds reports whether the machine lends the test key.
func holds(m *state.Machine) bool {
	return m.Use(func(k masterkey.Key) error {
		if string(k.Bytes()) != string(testKey().Bytes()) {
			panic("holds another key")
		}
		return nil
	}) == nil
}

// authority creates certificates and keeps a list of the clients.
type authority struct {
	cert, key []byte
	clients   []config.Client
}

func newAuthority() *authority {
	cert, key, err := pki.NewCA(serverName, time.Now())
	if err != nil {
		panic(err)
	}
	return &authority{cert: cert, key: key}
}

func (a *authority) store(t testing.TB, cert, key []byte, certFile, keyFile string) *pki.Store {
	t.Helper()
	dir := t.TempDir()
	for name, data := range map[string][]byte{config.CACert: a.cert, certFile: cert, keyFile: key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return must(pki.Open(dir, certFile, keyFile, serverName, time.Now))
}

func (a *authority) issue(t testing.TB, kind pki.Kind) *pki.Store {
	t.Helper()
	cert, key, err := pki.Issue(a.cert, a.key, kind, serverName, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if kind == pki.KindRescue {
		return a.store(t, cert, key, config.RescueCert, config.RescueKey)
	}
	return a.store(t, cert, key, config.PeerCert, config.PeerKey)
}

// client returns the API client with a certificate for role. A listed one has to exist before the instance starts.
func (a *authority) client(t testing.TB, role config.Role) Client {
	t.Helper()
	if role == config.RolePeer {
		return NewClient(pki.ControlClient(a.issue(t, pki.KindPeer)))
	}
	cert, key, fingerprint, err := pki.NewClient(string(role), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a.clients = append(a.clients, config.Client{Name: string(role), Role: role, Fingerprint: fingerprint})
	return NewClient(pki.ControlClient(a.store(t, cert, key, config.ClientCert, config.ClientKey)))
}

// events is a Recorder.
type events chan observe.Event

func (e events) Record(event observe.Event) { e <- event }

func (e events) next(t *testing.T) observe.Event {
	t.Helper()
	select {
	case event := <-e:
		return event
	case <-time.After(10 * time.Second):
		t.Fatal("no event")
		panic("unreachable")
	}
}

func (e events) want(t *testing.T, op observe.Operation, result observe.Result) observe.Event {
	t.Helper()
	event := e.next(t)
	if event.Operation != op || event.Result != result || (event.Err == nil) != (result == observe.ResultOK) {
		t.Errorf("got event %+v, want %s %s", event, op, result)
	}
	return event
}

type instance struct {
	machine *state.Machine
	cfg     *config.Config
	server  *tls.Config
	handler http.Handler
	addr    netip.AddrPort
	events  events
}

func parseConfig(nodeAddress string) *config.Config {
	return must(config.Parse(fmt.Appendf(nil, `{
		"keyID": %q, "serverName": %q, "ports": {"kms": 4050, "control": 4051, "metrics": 4052},
		"nodes": [{"name": "node-1", "uuid": "8f1c6d6e-0000-4000-8000-000000000001", "addresses": [%q]}],
		"rescueAddresses": ["192.0.2.50"], "clients": []
	}`, testKey().ID(), serverName, nodeAddress)))
}

// newInstance prepares an instance that does not listen yet.
func newInstance(t testing.TB, a *authority, nodeAddress string) *instance {
	t.Helper()
	i := &instance{
		machine: state.New(testKey().ID(), time.Now),
		cfg:     parseConfig(nodeAddress),
		events:  make(events, 100),
	}
	s := a.issue(t, pki.KindPeer)
	auth := pki.NewAuthorizer(s, a.clients)
	i.server = pki.ControlServer(s, auth)
	i.handler = NewHandler(i.machine, i.cfg, version, auth.Identify, i.events)
	return i
}

func startInstance(t testing.TB, a *authority, nodeAddress string) *instance {
	t.Helper()
	i := newInstance(t, a, nodeAddress)
	i.addr = serve(t, i.server, i.handler)
	return i
}

// serve runs Serve on loopback until the test ends.
func serve(t testing.TB, tlsConfig *tls.Config, h http.Handler) netip.AddrPort {
	t.Helper()
	l := must(net.Listen("tcp", net.JoinHostPort(loopback, "0")))
	serveOn(t, l, tlsConfig, h)
	return netip.MustParseAddrPort(l.Addr().String())
}

func serveOn(t testing.TB, l net.Listener, tlsConfig *tls.Config, h http.Handler) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, l, tlsConfig, h) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
}

func fingerprintOf(t testing.TB, certPEM []byte) string {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	c := must(x509.ParseCertificate(block.Bytes))
	return config.Fingerprint(sha256.Sum256(c.Raw)).String()
}
