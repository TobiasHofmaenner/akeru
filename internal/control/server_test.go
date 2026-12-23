package control

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

func TestCalls(t *testing.T) {
	a := newAuthority()
	admin, peer := a.client(t, config.RoleAdmin), a.client(t, config.RolePeer)
	i := startInstance(t, a, loopback)
	ctx := t.Context()

	check := func(got Status, err error, want state.State, epoch int64) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if got != (Status{State: want, KeyID: testKey().ID(), Epoch: epoch, Locked: want == state.Locked, Version: version, ConfigHash: i.cfg.Hash()}) {
			t.Errorf("got %+v, want %s with epoch %d", got, want, epoch)
		}
	}
	s, err := admin.Status(ctx, i.addr)
	check(s, err, state.Empty, 0)
	if _, _, err := peer.Key(ctx, i.addr); !errors.Is(err, ErrNotHolding) {
		t.Errorf("key from an empty instance: %v", err)
	}
	i.events.want(t, observe.OpKeySent, observe.ResultFailed)

	key := testKey()
	s, err = admin.Unlock(ctx, i.addr, 5, key)
	check(s, err, state.Holding, 5)
	if !bytes.Equal(key.Bytes(), testKey().Bytes()) {
		t.Error("Unlock changed the key of the caller")
	}
	if e := i.events.want(t, observe.OpUnlock, observe.ResultOK); e.Node != "node-1" || e.Source != netip.MustParseAddr(loopback) ||
		e.Fingerprint != a.clients[0].Fingerprint.String() {
		t.Errorf("got event %+v", e)
	}

	got, epoch, err := peer.Key(ctx, i.addr)
	if err != nil || epoch != 5 || !bytes.Equal(got.Bytes(), testKey().Bytes()) {
		t.Errorf("key: epoch %d, %v", epoch, err)
	}
	i.events.want(t, observe.OpKeySent, observe.ResultOK)

	before := time.Now().UnixMilli()
	s, err = admin.Lock(ctx, i.addr)
	check(s, err, state.Locked, s.Epoch)
	if s.Epoch < before {
		t.Errorf("epoch %d of the lock is older than the call", s.Epoch)
	}
	i.events.want(t, observe.OpLock, observe.ResultOK)
	if _, _, err := peer.Key(ctx, i.addr); !errors.Is(err, ErrNotHolding) {
		t.Errorf("key from a locked instance: %v", err)
	}
	// A lock was faster than the peer. An alert reports refused copies, and this is none.
	i.events.want(t, observe.OpKeySent, observe.ResultFailed)
	if len(i.events) != 0 {
		t.Errorf("another event: %+v", <-i.events) // an accepted status is not recorded
	}
}

func TestUnlockRefused(t *testing.T) {
	a := newAuthority()
	admin := a.client(t, config.RoleAdmin)
	i := startInstance(t, a, loopback)
	locked := i.machine.Lock().Pair

	s, err := admin.Unlock(t.Context(), i.addr, locked.Epoch, testKey())
	var pairError *PairError
	if !errors.As(err, &pairError) || pairError.Status.Pair() != locked || s != pairError.Status {
		t.Errorf("not newer than the lock: got %+v, %v", s, err)
	}
	i.events.want(t, observe.OpUnlock, observe.ResultRefused)

	s, err = admin.Unlock(t.Context(), i.addr, locked.Epoch+1, otherKey())
	if !errors.Is(err, ErrKeyID) || s.Pair() != locked {
		t.Errorf("wrong key: got %+v, %v", s, err)
	}
	i.events.want(t, observe.OpUnlock, observe.ResultRefused)
	if holds(i.machine) {
		t.Error("holds a key")
	}
}

func TestRoles(t *testing.T) {
	calls := []struct {
		name  string
		call  func(context.Context, Client, netip.AddrPort) error
		op    observe.Operation
		roles []config.Role
	}{
		{"status", func(ctx context.Context, c Client, i netip.AddrPort) error { _, err := c.Status(ctx, i); return err },
			observe.OpStatus, []config.Role{config.RolePeer, config.RoleAdmin, config.RoleAlarm}},
		{"key", func(ctx context.Context, c Client, i netip.AddrPort) error { _, _, err := c.Key(ctx, i); return err },
			observe.OpKeySent, []config.Role{config.RolePeer}},
		{"unlock", func(ctx context.Context, c Client, i netip.AddrPort) error {
			_, err := c.Unlock(ctx, i, 5, testKey())
			return err
		}, observe.OpUnlock, []config.Role{config.RoleAdmin}},
		{"lock", func(ctx context.Context, c Client, i netip.AddrPort) error { _, err := c.Lock(ctx, i); return err },
			observe.OpLock, []config.Role{config.RoleAdmin, config.RoleAlarm}},
	}
	a := newAuthority()
	clients := map[config.Role]Client{}
	for _, role := range []config.Role{config.RolePeer, config.RoleAdmin, config.RoleAlarm} {
		clients[role] = a.client(t, role)
	}
	for _, c := range calls {
		allowed := map[config.Role]bool{}
		for _, role := range c.roles {
			allowed[role] = true
		}
		for role, client := range clients {
			t.Run(c.name+" "+string(role), func(t *testing.T) {
				i := startInstance(t, a, loopback)
				before := must(i.machine.Unlock(5, testKey()))
				err := c.call(t.Context(), client, i.addr)
				if allowed[role] {
					if err != nil {
						t.Error(err)
					}
					return
				}
				if !errors.Is(err, ErrForbidden) {
					t.Errorf("got %v", err)
				}
				i.events.want(t, c.op, observe.ResultRefused)
				if i.machine.Snapshot() != before {
					t.Error("the state changed")
				}
			})
		}
	}
}

func TestKeyOnlyForListedAddress(t *testing.T) {
	a := newAuthority()
	peer := a.client(t, config.RolePeer)
	i := startInstance(t, a, "192.0.2.11")
	must(i.machine.Unlock(5, testKey()))
	if _, _, err := peer.Key(t.Context(), i.addr); !errors.Is(err, ErrForbidden) {
		t.Errorf("got %v", err)
	}
	if e := i.events.want(t, observe.OpKeySent, observe.ResultRefused); e.Node != "" {
		t.Errorf("got event %+v", e)
	}
	if _, err := peer.Status(t.Context(), i.addr); err != nil {
		t.Errorf("the status does not depend on the address: %v", err)
	}
}

func TestRefusedConnections(t *testing.T) {
	a := newAuthority()
	unlisted := a.client(t, config.RoleAdmin)
	unlistedPrint := a.clients[0].Fingerprint.String()
	a.clients = nil
	i := startInstance(t, a, loopback)

	if _, err := unlisted.Lock(t.Context(), i.addr); err == nil {
		t.Error("accepted a certificate that is not listed")
	}
	e := i.events.want(t, observe.OpConnection, observe.ResultRefused)
	if e.Reason != observe.ReasonCertificate || e.Fingerprint != unlistedPrint || e.Node != "node-1" {
		t.Errorf("got event %+v", e)
	}

	rescueCert, rescueKey, err := pki.Issue(a.cert, a.key, pki.KindRescue, serverName, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rescue := NewClient(pki.ControlClient(a.store(t, rescueCert, rescueKey, config.RescueCert, config.RescueKey)))
	if _, err := rescue.Status(t.Context(), i.addr); err == nil {
		t.Error("accepted a rescue certificate")
	}
	e = i.events.want(t, observe.OpConnection, observe.ResultRefused)
	if e.Reason != observe.ReasonCertificate || e.Fingerprint != fingerprintOf(t, rescueCert) {
		t.Errorf("got event %+v", e)
	}

	for name, talk := range map[string]func(net.Conn){
		"plain HTTP": func(c net.Conn) { _, _ = io.WriteString(c, "GET /v1/status HTTP/1.1\r\n\r\n") },
		"no certificate": func(c net.Conn) {
			_, _ = tls.Client(c, &tls.Config{InsecureSkipVerify: true}).Read(make([]byte, 1))
		},
		"closed at once": func(net.Conn) {},
	} {
		c := must(net.Dial("tcp", i.addr.String()))
		talk(c)
		c.Close()
		if e := i.events.want(t, observe.OpConnection, observe.ResultRefused); e.Reason != observe.ReasonHandshake || e.Fingerprint != "" {
			t.Errorf("%s: got event %+v", name, e)
		}
	}
	if i.machine.Snapshot() != (state.Snapshot{State: state.Empty}) {
		t.Error("the state changed")
	}
}

// An unknown client decides how long the error of its connection is. The log must stay short, and contain it only once.
func TestLogOfRefusedConnections(t *testing.T) {
	var logged safeBuffer
	previous := log.Writer()
	log.SetOutput(&logged) // where net/http would write
	defer log.SetOutput(previous)

	a := newAuthority()
	i := newInstance(t, a, loopback)
	observer := observe.New(slog.New(slog.NewTextHandler(&logged, nil)), time.Now, version, "", observe.Sources{Snapshot: i.machine.Snapshot})
	identify := pki.NewAuthorizer(a.issue(t, pki.KindPeer), nil).Identify
	addr := serve(t, i.server, NewHandler(i.machine, i.cfg, version, identify, observer))

	var protocols []string
	for n := range 240 {
		protocols = append(protocols, fmt.Sprintf("%0250d", n))
	}
	// Names like these appear in the error of x509 if a certificate does not have the right one.
	names := []string{serverName}
	for n := range 500 {
		names = append(names, fmt.Sprintf("%063d.%063d.example", n, n))
	}
	ownKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotAfter: time.Now().Add(time.Hour)}
	own := must(x509.CreateCertificate(rand.Reader, template, template, ownKey.Public(), ownKey))

	for name, config := range map[string]*tls.Config{
		"names of protocols":   {NextProtos: protocols},
		"names in certificate": {Certificates: []tls.Certificate{{Certificate: [][]byte{own}, PrivateKey: ownKey}}},
	} {
		logged.reset()
		observer.Flush()
		config.InsecureSkipVerify = true
		c := must(net.Dial("tcp", addr.String()))
		if _, err := tls.Client(c, config).Read(make([]byte, 1)); err == nil {
			t.Errorf("%s: the connection was accepted", name)
		}
		c.Close()
		for end := time.Now().Add(10 * time.Second); !strings.Contains(logged.String(), "msg=audit") && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond) // net/http would write its line at about the same time
		if text := logged.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, "msg=audit") || len(text) > 1500 {
			t.Errorf("%s: the log has %d bytes in %d lines: %.300q", name, len(text), strings.Count(text, "\n"), text)
		}
	}

	// Everything else that net/http reports still gets there.
	logged.reset()
	must(errorLog{}.Write([]byte("http: panic serving\n")))
	if !strings.Contains(logged.String(), "panic serving") {
		t.Errorf("got %q", logged.String())
	}
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *safeBuffer) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Reset()
}

// request sends a request that Client would not send, over HTTP without TLS.
func request(t testing.TB, h http.Handler, method, path string, header http.Header, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, body)
	r.TLS = &tls.ConnectionState{}
	r.RemoteAddr = "127.0.0.1:1"
	for k, v := range header {
		r.Header[k] = v
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func identifyAs(role config.Role) func(tls.ConnectionState) (pki.Identity, error) {
	return func(tls.ConnectionState) (pki.Identity, error) { return pki.Identity{Role: role}, nil }
}

func TestMalformedRequests(t *testing.T) {
	epoch := func(s string) http.Header { return http.Header{EpochHeader: {s}} }
	key := string(testKey().Bytes())
	tests := []struct {
		name, method, path string
		header             http.Header
		body               io.Reader
		code               int
	}{
		{"no body", "POST", "/v1/unlock", epoch("5"), nil, 400},
		{"body too short", "POST", "/v1/unlock", epoch("5"), strings.NewReader(key[1:]), 400},
		{"body too long", "POST", "/v1/unlock", epoch("5"), strings.NewReader(key + "k"), 400},
		{"unknown length", "POST", "/v1/unlock", epoch("5"), io.MultiReader(strings.NewReader(key)), 400},
		{"zeros", "POST", "/v1/unlock", epoch("5"), strings.NewReader(strings.Repeat("\x00", 32)), 400},
		{"no epoch", "POST", "/v1/unlock", nil, strings.NewReader(key), 400},
		{"negative epoch", "POST", "/v1/unlock", epoch("-5"), strings.NewReader(key), 400},
		{"epoch with sign", "POST", "/v1/unlock", epoch("+5"), strings.NewReader(key), 400},
		{"epoch after 2200", "POST", "/v1/unlock", epoch(strconv.FormatInt(state.MaxEpoch+1, 10)), strings.NewReader(key), 400},
		{"epoch too large for a number", "POST", "/v1/unlock", epoch("9223372036854775808"), strings.NewReader(key), 400},
		{"epoch is no number", "POST", "/v1/unlock", epoch("0x5"), strings.NewReader(key), 400},
		{"unlock with GET", "GET", "/v1/unlock", epoch("5"), strings.NewReader(key), 405},
		{"lock with GET", "GET", "/v1/lock", nil, nil, 405},
		{"key with POST", "POST", "/v1/key", nil, nil, 405},
		{"unknown path", "GET", "/v1/other", nil, nil, 404},
		{"unknown version", "GET", "/v2/status", nil, nil, 404},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, rec := state.New(testKey().ID(), time.Now), make(events, 1)
			h := NewHandler(m, parseConfig(loopback), version, identifyAs(config.RoleAdmin), rec)
			w := request(t, h, tt.method, tt.path, tt.header, tt.body)
			if w.Code != tt.code {
				t.Errorf("got %d", w.Code)
			}
			if strings.Contains(w.Body.String(), key[:4]) {
				t.Error("the answer contains key material")
			}
			if m.Snapshot() != (state.Snapshot{State: state.Empty}) {
				t.Error("the state changed")
			}
			if tt.code == 400 {
				if e := rec.want(t, observe.OpUnlock, observe.ResultRefused); strings.Contains(e.Err.Error(), key[:4]) {
					t.Error("the event contains key material")
				}
			}
		})
	}
}

// A connection can live longer than the validity of its certificate.
func TestEveryRequestIsIdentified(t *testing.T) {
	m, rec := state.New(testKey().ID(), time.Now), make(events, 1)
	fail := func(tls.ConnectionState) (pki.Identity, error) {
		return pki.Identity{Fingerprint: config.Fingerprint{1}}, errors.New("expired")
	}
	h := NewHandler(m, parseConfig(loopback), version, fail, rec)
	if w := request(t, h, "GET", "/v1/status", nil, nil); w.Code != http.StatusForbidden {
		t.Errorf("got %d", w.Code)
	}
	if e := rec.want(t, observe.OpStatus, observe.ResultRefused); e.Fingerprint != (config.Fingerprint{1}).String() {
		t.Errorf("got event %+v", e)
	}
}

func FuzzUnlock(f *testing.F) {
	f.Add("5", testKey().Bytes())
	f.Add("5", otherKey().Bytes())
	f.Add("-5", testKey().Bytes())
	f.Add("", []byte{})
	f.Add("9223372036854775808", make([]byte, masterkey.Size))
	cfg := parseConfig(loopback)
	f.Fuzz(func(t *testing.T, epoch string, body []byte) {
		m := state.New(testKey().ID(), time.Now)
		h := NewHandler(m, cfg, version, identifyAs(config.RoleAdmin), make(events, 1))
		w := request(t, h, "POST", "/v1/unlock", http.Header{EpochHeader: {epoch}}, bytes.NewReader(body))
		s := m.Snapshot()
		if accepted := w.Code == http.StatusOK; accepted != (s.State == state.Holding) {
			t.Errorf("answer %d in state %s", w.Code, s.State)
		} else if !accepted {
			if s != (state.Snapshot{State: state.Empty}) {
				t.Errorf("changed the state to %+v", s)
			}
			return
		}
		if n, err := strconv.ParseInt(epoch, 10, 64); err != nil || n != s.Pair.Epoch || !bytes.Equal(body, testKey().Bytes()) {
			t.Errorf("accepted epoch %q and body %x", epoch, body)
		}
	})
}

// pipeListener accepts connections that have no buffer, so that a receiver that does not read is noticed at once.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error { close(l.closed); return nil }

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *pipeListener) dial() net.Conn {
	client, server := net.Pipe()
	l.conns <- pipeConn{server}
	return client
}

type pipeConn struct{ net.Conn }

func (pipeConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(loopback), Port: 1} }

// A lock must not be confirmed while a copy of the key is on its way, and a peer that does not read must not delay it for
// longer than a client waits.
func TestLockWaitsForKeyOnItsWay(t *testing.T) {
	t.Parallel()
	a := newAuthority()
	i := newInstance(t, a, loopback)
	i.server.SessionTicketsDisabled = true // the client would have to read them first
	l := newPipeListener()
	serveOn(t, l, i.server, i.handler)
	must(i.machine.Unlock(5, testKey()))

	raw := l.dial()
	defer raw.Close()
	c := tls.Client(raw, pki.ControlClient(a.issue(t, pki.KindPeer)))
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	must(io.WriteString(c, "GET /v1/key HTTP/1.1\r\nHost: instance\r\n\r\n"))
	must(io.ReadFull(raw, make([]byte, 1))) // the key is on its way now

	if s := i.machine.Lock(); s.State != state.Locked {
		t.Errorf("got %+v", s)
	}
	if d := time.Since(start); d < keyWriteTimeout || d >= callTimeout {
		t.Errorf("the lock was confirmed after %s", d)
	}
	i.events.want(t, observe.OpKeySent, observe.ResultFailed)
}

// Neither a silent client nor one that keeps its connection may occupy the instance for long.
func TestServerTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority()
		i := newInstance(t, a, loopback)
		l := newPipeListener()
		serveOn(t, l, i.server, i.handler)

		untilClosed := func(c net.Conn) time.Duration {
			start := time.Now()
			_, _ = io.Copy(io.Discard, c)
			return time.Since(start)
		}
		silent := l.dial()
		if d := untilClosed(silent); d != serverTimeout {
			t.Errorf("a silent connection was closed after %s", d)
		}
		i.events.want(t, observe.OpConnection, observe.ResultRefused)

		for name, send := range map[string]string{
			"no request":      "",
			"half a header":   "GET /v1/status HTTP/1.1\r\n",
			"no body":         "POST /v1/unlock HTTP/1.1\r\nHost: instance\r\nAkeru-Epoch: 5\r\nContent-Length: 32\r\n\r\n",
			"no next request": "GET /v1/status HTTP/1.1\r\nHost: instance\r\n\r\n",
		} {
			c := tls.Client(l.dial(), pki.ControlClient(a.issue(t, pki.KindPeer)))
			go func() { _, _ = io.WriteString(c, send) }()
			// net/http waits a moment before it closes a connection on which data could still arrive.
			if d := untilClosed(c); d > serverTimeout+time.Second {
				t.Errorf("%s: the connection was closed after %s", name, d)
			}
		}
	})
}

func TestServeEnds(t *testing.T) {
	a := newAuthority()
	i := newInstance(t, a, loopback)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	l := must(net.Listen("tcp", net.JoinHostPort(loopback, "0")))
	if err := Serve(ctx, l, i.server, i.handler); err != nil {
		t.Errorf("the end of the context is not an error: %v", err)
	}
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the listener is not closed: %v", err)
	}

	l = must(net.Listen("tcp", net.JoinHostPort(loopback, "0")))
	l.Close()
	if err := Serve(t.Context(), l, i.server, i.handler); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a broken listener: got %v", err)
	}
}
