package kmsserver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"uuid"

	"github.com/siderolabs/kms-client/api/kms"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/resolver"
	"google.golang.org/grpc/resolver/manual"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/limit"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
	"github.com/TobiasHofmaenner/akeru/internal/seal"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

// Both sources of a key fit: the instance and the rescue.
var (
	_ KeySource = (*state.Machine)(nil)
	_ KeySource = (*masterkey.Slot)(nil)
)

const serverName = "keys.example.onion"

var (
	uuid1 = uuid.MustParse("8f1c6d6e-0000-4000-8000-000000000001")
	uuid2 = uuid.MustParse("8f1c6d6e-0000-4000-8000-000000000002")
	uuid3 = uuid.MustParse("8f1c6d6e-0000-4000-8000-000000000003")

	passphrase = bytes.Repeat([]byte{0x5a}, seal.PassphraseSize)
)

// inventory returns a configuration in which node-1 has the given address.
func inventory(node1 string) *config.Config {
	return &config.Config{Nodes: []config.Node{
		{Name: "node-1", UUID: uuid1, Addresses: []netip.Addr{netip.MustParseAddr(node1)}},
		{Name: "node-2", UUID: uuid2, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.12")}},
	}}
}

func testKey(t *testing.T, fill byte) masterkey.Key {
	t.Helper()
	key, err := masterkey.New(bytes.Repeat([]byte{fill}, masterkey.Size))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// emptySlot returns a slot that accepts testKey(t, 1).
func emptySlot(t *testing.T) *masterkey.Slot {
	t.Helper()
	return masterkey.NewSlot(testKey(t, 1).ID(), uuid1, uuid2, uuid3)
}

// nodeKey returns the key of a node below testKey(t, fill).
func nodeKey(t *testing.T, fill byte, node uuid.UUID) (k masterkey.NodeKey) {
	t.Helper()
	key := testKey(t, fill)
	slot := masterkey.NewSlot(key.ID(), node)
	if err := slot.Put(key); err != nil {
		t.Fatal(err)
	}
	if err := slot.UseNode(node, func(got masterkey.NodeKey) error { k = got; return nil }); err != nil {
		t.Fatal(err)
	}
	return k
}

func fullSlot(t *testing.T) *masterkey.Slot {
	t.Helper()
	slot := emptySlot(t)
	if err := slot.Put(testKey(t, 1)); err != nil {
		t.Fatal(err)
	}
	return slot
}

// tlsPair returns the configuration of a server and of a client that trusts it. The validity includes the year 2000, in
// which the clock of synctest starts.
var tlsPair = sync.OnceValues(newTLSPair)

func newTLSPair() (server, client *tls.Config) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2199, 1, 1, 0, 0, 0, 0, time.UTC),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		panic(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	server = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	return server, &tls.Config{RootCAs: roots, ServerName: serverName, NextProtos: []string{"h2"}}
}

// recorder keeps the events. Requests are recorded after their answer, so tests wait for an event.
type recorder chan observe.Event

func newRecorder() recorder { return make(recorder, 100) }

func (r recorder) Record(e observe.Event) { r <- e }

func (r recorder) next(t *testing.T) observe.Event {
	t.Helper()
	select {
	case e := <-r:
		return e
	case <-time.After(20 * time.Second):
		t.Fatal("no event was recorded")
		return observe.Event{}
	}
}

func (r recorder) none(t *testing.T) {
	t.Helper()
	select {
	case e := <-r:
		t.Errorf("unexpected event: %+v", e)
	default:
	}
}

// run starts Run and returns a function that stops it.
func run(t *testing.T, listen func() (net.Listener, error), cfg *config.Config, keys KeySource,
	rec observe.Recorder) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	server, _ := tlsPair()
	go func() { done <- Run(ctx, listen, server, cfg, keys, rec) }()
	return func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

// startTCP starts an instance on a loopback address.
func startTCP(t *testing.T, cfg *config.Config, keys KeySource) (string, recorder) {
	t.Helper()
	l := listenTCP(t)
	rec := newRecorder()
	t.Cleanup(run(t, func() (net.Listener, error) { return l, nil }, cfg, keys, rec))
	return l.Addr().String(), rec
}

func listenTCP(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// dialLikeTalos creates a client as Talos does it for each request: the default gRPC settings, and a resolver that returns
// several addresses for one name.
func dialLikeTalos(t *testing.T, addresses ...string) kms.KMSServiceClient {
	t.Helper()
	var s resolver.State
	for _, a := range addresses {
		s.Endpoints = append(s.Endpoints, resolver.Endpoint{Addresses: []resolver.Address{{Addr: a}}})
	}
	r := manual.NewBuilderWithScheme("test")
	r.InitialState(s)
	_, client := tlsPair()
	conn, err := grpc.NewClient("test:///"+serverName, grpc.WithResolvers(r), grpc.WithNoProxy(),
		grpc.WithTransportCredentials(credentials.NewTLS(client)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return kms.NewKMSServiceClient(conn)
}

// talosContext has the time limit that Talos uses for a request.
func talosContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestNextInstanceAnswers(t *testing.T) {
	tests := map[string]func(t *testing.T) string{
		"first closed": func(t *testing.T) string {
			l := listenTCP(t)
			l.Close()
			return l.Addr().String()
		},
		"first silent": func(t *testing.T) string {
			return listenTCP(t).Addr().String() // the kernel accepts the connection, nobody answers
		},
		"first with an outdated inventory": func(t *testing.T) string {
			address, _ := startTCP(t, inventory("192.0.2.11"), fullSlot(t))
			return address
		},
		"first above the connection limit": func(t *testing.T) string {
			address, _ := startTCP(t, inventory("127.0.0.1"), fullSlot(t))
			_, client := tlsPair()
			for range limit.PerSource {
				c, err := tls.Dial("tcp", address, client)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
			}
			return address
		},
	}
	for name, first := range tests {
		t.Run(name, func(t *testing.T) {
			second, rec := startTCP(t, inventory("127.0.0.1"), fullSlot(t))
			addresses := []string{first(t), second}

			sealed, err := dialLikeTalos(t, addresses...).Seal(talosContext(t),
				&kms.Request{NodeUuid: uuid1.String(), Data: passphrase})
			if err != nil {
				t.Fatal(err)
			}
			if e := rec.next(t); e.Operation != observe.OpSeal || e.Result != observe.ResultOK {
				t.Errorf("wrong event: %+v", e)
			}
			opened, err := dialLikeTalos(t, addresses...).Unseal(talosContext(t),
				&kms.Request{NodeUuid: uuid1.String(), Data: sealed.Data})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(opened.Data, passphrase) {
				t.Error("the passphrase changed")
			}
			if e := rec.next(t); e.Operation != observe.OpUnseal || e.Result != observe.ResultOK {
				t.Errorf("wrong event: %+v", e)
			}
		})
	}
}

// This is the reason for closing connections instead of answering: after an error Talos does not ask the next instance.
func TestErrorIsFinal(t *testing.T) {
	outdated := inventory("127.0.0.1")
	outdated.Nodes[0].UUID = uuid3
	first, firstRec := startTCP(t, outdated, fullSlot(t))
	second, secondRec := startTCP(t, inventory("127.0.0.1"), fullSlot(t))

	_, err := dialLikeTalos(t, first, second).Seal(talosContext(t),
		&kms.Request{NodeUuid: uuid1.String(), Data: passphrase})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("got %v", err)
	}
	if e := firstRec.next(t); e.Result != observe.ResultRefused {
		t.Errorf("wrong event: %+v", e)
	}
	secondRec.none(t)
}

func TestRequests(t *testing.T) {
	blob := func(fill byte, node uuid.UUID) []byte {
		b, err := seal.Seal(nodeKey(t, fill, node), passphrase)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good := blob(1, uuid1)
	changed := func(i int) []byte {
		b := slices.Clone(good)
		b[i] ^= 0x80
		return b
	}
	id := uuid1.String()

	tests := []struct {
		name      string
		operation observe.Operation
		uuid      string
		data      []byte
		code      codes.Code
	}{
		{"seal", observe.OpSeal, id, passphrase, codes.OK},
		{"seal, upper case UUID", observe.OpSeal, strings.ToUpper(id), passphrase, codes.OK},
		{"seal, no UUID", observe.OpSeal, "", passphrase, codes.InvalidArgument},
		{"seal, not a UUID", observe.OpSeal, "node-1", passphrase, codes.InvalidArgument},
		{"seal, UUID of another address", observe.OpSeal, uuid2.String(), passphrase, codes.PermissionDenied},
		{"seal, unlisted UUID", observe.OpSeal, uuid3.String(), passphrase, codes.PermissionDenied},
		{"seal, zero UUID", observe.OpSeal, uuid.Nil().String(), passphrase, codes.PermissionDenied},
		{"seal, no data", observe.OpSeal, id, nil, codes.InvalidArgument},
		{"seal, too short", observe.OpSeal, id, passphrase[1:], codes.InvalidArgument},
		{"seal, too long", observe.OpSeal, id, make([]byte, 33), codes.InvalidArgument},
		{"seal, above the message limit", observe.OpSeal, id, make([]byte, maxMessageSize), codes.ResourceExhausted},

		{"unseal", observe.OpUnseal, id, good, codes.OK},
		{"unseal, UUID of another address", observe.OpUnseal, uuid2.String(), blob(1, uuid2), codes.PermissionDenied},
		{"unseal, blob of another node", observe.OpUnseal, id, blob(1, uuid2), codes.InvalidArgument},
		{"unseal, no data", observe.OpUnseal, id, nil, codes.InvalidArgument},
		{"unseal, too short", observe.OpUnseal, id, good[:seal.BlobSize-1], codes.InvalidArgument},
		{"unseal, too long", observe.OpUnseal, id, append(slices.Clone(good), 0), codes.InvalidArgument},
		{"unseal, unknown version", observe.OpUnseal, id, changed(0), codes.InvalidArgument},
		{"unseal, foreign key ID", observe.OpUnseal, id, blob(2, uuid1), codes.FailedPrecondition},
		{"unseal, changed", observe.OpUnseal, id, changed(seal.BlobSize - 1), codes.InvalidArgument},
	}
	address, rec := startTCP(t, inventory("127.0.0.1"), fullSlot(t))
	client := dialLikeTalos(t, address)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := client.Seal
			if tt.operation == observe.OpUnseal {
				call = client.Unseal
			}
			resp, err := call(talosContext(t), &kms.Request{NodeUuid: tt.uuid, Data: tt.data})
			if status.Code(err) != tt.code {
				t.Fatalf("got %v, want code %s", err, tt.code)
			}
			result := observe.ResultRefused
			if tt.code == codes.OK {
				result = observe.ResultOK
				if tt.operation == observe.OpUnseal && !bytes.Equal(resp.Data, passphrase) {
					t.Error("wrong passphrase")
				}
				if tt.operation == observe.OpSeal {
					got, err := seal.Unseal(nodeKey(t, 1, uuid1), resp.Data)
					if err != nil || !bytes.Equal(got, passphrase) {
						t.Errorf("the blob does not contain the passphrase: %v", err)
					}
				}
			}
			e := rec.next(t)
			if (e.Err != nil) != (err != nil) {
				t.Errorf("the event has the error %v", e.Err)
			}
			e.Err = nil
			want := observe.Event{Operation: tt.operation, Result: result, Node: "node-1",
				Source: netip.MustParseAddr("127.0.0.1")}
			if e != want {
				t.Errorf("got event %+v, want %+v", e, want)
			}
		})
	}
	rec.none(t)
}

func TestUnknownMethod(t *testing.T) {
	address, rec := startTCP(t, inventory("127.0.0.1"), fullSlot(t))
	_, client := tlsPair()
	conn, err := grpc.NewClient("passthrough:///"+address, grpc.WithNoProxy(),
		grpc.WithTransportCredentials(credentials.NewTLS(client)), grpc.WithAuthority(serverName))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	err = conn.Invoke(talosContext(t), "/sidero.kms.KMSService/Other", &kms.Request{}, &kms.Response{})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("got %v", err)
	}
	rec.none(t)
}

// lockedInUse loses its key after a handler has finished its checks and before it gets the key.
type lockedInUse struct{ *masterkey.Slot }

func (s lockedInUse) UseNode(node uuid.UUID, f func(masterkey.NodeKey) error) error {
	s.Clear()
	return s.Slot.UseNode(node, f)
}

func TestLockDuringRequest(t *testing.T) {
	first, firstRec := startTCP(t, inventory("127.0.0.1"), lockedInUse{fullSlot(t)})
	second, secondRec := startTCP(t, inventory("127.0.0.1"), fullSlot(t))
	req := &kms.Request{NodeUuid: uuid1.String(), Data: passphrase}

	_, err := dialLikeTalos(t, first, second).Seal(talosContext(t), req)
	if status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), masterkey.ErrNoKey.Error()) {
		t.Errorf("got %v, want a closed connection and no answer", err)
	}
	if e := firstRec.next(t); e.Operation != observe.OpSeal || e.Result != observe.ResultFailed ||
		!strings.Contains(e.Err.Error(), masterkey.ErrNoKey.Error()) {
		t.Errorf("wrong event: %+v", e)
	}
	secondRec.none(t)

	// Talos repeats the request with a new connection. The port of the first instance is closed now.
	if _, err := dialLikeTalos(t, first, second).Seal(talosContext(t), req); err != nil {
		t.Error(err)
	}
	if e := secondRec.next(t); e.Result != observe.ResultOK {
		t.Errorf("wrong event: %+v", e)
	}
}

func TestSecretsAreWiped(t *testing.T) {
	ctx := peer.NewContext(t.Context(), &peer.Peer{Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 11)}})
	s := &service{cfg: inventory("192.0.2.11"), keys: fullSlot(t)}
	req := &kms.Request{NodeUuid: uuid1.String(), Data: slices.Clone(passphrase)}
	resp, err := s.Seal(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(req.Data, make([]byte, seal.PassphraseSize)) {
		t.Error("the passphrase in the request was not overwritten")
	}
	resp, err = s.Unseal(ctx, &kms.Request{NodeUuid: uuid1.String(), Data: resp.Data})
	if err != nil {
		t.Fatal(err)
	}
	audit{}.HandleRPC(ctx, &stats.OutPayload{Payload: resp})
	if !bytes.Equal(resp.Data, make([]byte, seal.PassphraseSize)) {
		t.Error("the passphrase in the response was not overwritten")
	}
}

func TestUnlistedRequester(t *testing.T) {
	s := &service{cfg: inventory("192.0.2.11"), keys: fullSlot(t)}
	for name, ctx := range map[string]context.Context{
		"no peer":       t.Context(),
		"not TCP":       peer.NewContext(t.Context(), &peer.Peer{Addr: &net.UnixAddr{Name: "socket"}}),
		"other address": peer.NewContext(t.Context(), &peer.Peer{Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 99)}}),
	} {
		for _, id := range []uuid.UUID{uuid1, uuid.Nil()} {
			_, err := s.Seal(ctx, &kms.Request{NodeUuid: id.String(), Data: slices.Clone(passphrase)})
			if status.Code(err) != codes.PermissionDenied {
				t.Errorf("%s, %s: got %v", name, id, err)
			}
		}
	}
}

func TestListenFails(t *testing.T) {
	want := errors.New("port in use")
	server, _ := tlsPair()
	err := Run(t.Context(), func() (net.Listener, error) { return nil, want }, server, inventory("192.0.2.11"),
		fullSlot(t), newRecorder())
	if !errors.Is(err, want) {
		t.Errorf("got %v", err)
	}
}

func TestAcceptFails(t *testing.T) {
	l := listenTCP(t)
	l.Close()
	server, _ := tlsPair()
	err := Run(t.Context(), func() (net.Listener, error) { return l, nil }, server, inventory("192.0.2.11"),
		fullSlot(t), newRecorder())
	if !errors.Is(err, net.ErrClosed) {
		t.Errorf("got %v", err)
	}
}

// A lock and an unlock directly after each other. The port has to be free when Run opens it again, also if gRPC has not
// begun to accept connections before the lock.
func TestPortOpensAgainAtOnce(t *testing.T) {
	host := "127.0.0.1"
	if runtime.GOOS == "linux" {
		host = "127.9.9.9" // no other test can take the port there while it is closed
	}
	first, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	address := first.Addr().String()
	first.Close()
	slot := emptySlot(t)
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	server, _ := tlsPair()
	go func() {
		listen := func() (net.Listener, error) { return net.Listen("tcp", address) }
		ended <- Run(ctx, listen, server, inventory(host), slot, newRecorder())
	}()
	for i := range 2000 {
		if err := slot.Put(testKey(t, 1)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(i%200) * time.Microsecond) // from too early for Run to too late for the mistake
		slot.Clear()
	}
	cancel()
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

// The tests below use the clock of synctest, which advances only when every goroutine waits. It needs connections in memory.

func TestPortFollowsKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slot := emptySlot(t)
		network := &memoryNetwork{}
		stop := run(t, network.listen, inventory("192.0.2.11"), slot, newRecorder())

		synctest.Wait()
		if network.dial("192.0.2.11") != nil {
			t.Error("the port is open without a key")
		}
		for range 2 {
			if err := slot.Put(testKey(t, 1)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			silent, established := network.dial("192.0.2.11"), network.dial("192.0.2.11")
			if silent == nil || established == nil {
				t.Fatal("the port is closed although a key is held")
			}
			secure := handshakeAsClient(t, established)

			start := time.Now()
			slot.Clear()
			synctest.Wait()
			if network.dial("192.0.2.11") != nil {
				t.Error("the port is open without a key")
			}
			readUntilClosed(silent)
			readUntilClosed(secure)
			if d := time.Since(start); d != 0 {
				t.Errorf("the connections were closed after %s", d)
			}
		}

		if err := slot.Put(testKey(t, 1)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		open := network.dial("192.0.2.11")
		stop()
		readUntilClosed(open)
		if network.dial("192.0.2.11") != nil {
			t.Error("the port is open after the end")
		}
	})
}

func TestConnectionRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		network, rec := &memoryNetwork{}, newRecorder()
		cfg := inventory("192.0.2.11")
		stop := run(t, network.listen, cfg, fullSlot(t), rec)
		defer stop()
		synctest.Wait()

		if n := readUntilClosed(network.dial("192.0.2.99")); n != 0 {
			t.Errorf("an unlisted address received %d bytes", n)
		}
		want := observe.Event{Operation: observe.OpConnection, Result: observe.ResultRefused,
			Reason: observe.ReasonAddress, Source: netip.MustParseAddr("192.0.2.99")}
		if e := rec.next(t); e != want {
			t.Errorf("got event %+v, want %+v", e, want)
		}

		var open []net.Conn
		for range limit.PerSource {
			open = append(open, network.dial("192.0.2.11"))
		}
		synctest.Wait()
		rec.none(t)
		// The same address in the form that a dual stack socket reports.
		if n := readUntilClosed(network.dial("::ffff:192.0.2.11")); n != 0 {
			t.Errorf("a connection above the limit received %d bytes", n)
		}
		want = observe.Event{Operation: observe.OpConnection, Result: observe.ResultRefused,
			Reason: observe.ReasonLimit, Node: "node-1", Source: netip.MustParseAddr("192.0.2.11")}
		if e := rec.next(t); e != want {
			t.Errorf("got event %+v, want %+v", e, want)
		}
		handshakeAsClient(t, network.dial("192.0.2.12")).Close() // the limit is per address

		open[0].Close()
		synctest.Wait()
		if e := rec.next(t); e.Reason != observe.ReasonHandshake {
			t.Errorf("wrong event: %+v", e)
		}
		handshakeAsClient(t, network.dial("192.0.2.11")).Close() // a closed connection does not count
	})
}

func TestTimeLimits(t *testing.T) {
	start := func(t *testing.T, keys KeySource) (*memoryNetwork, recorder, func()) {
		t.Helper()
		network, rec := &memoryNetwork{}, newRecorder()
		stop := run(t, network.listen, inventory("192.0.2.11"), keys, rec)
		synctest.Wait()
		return network, rec, stop
	}

	t.Run("no handshake", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			network, rec, stop := start(t, fullSlot(t))
			defer stop()
			begin := time.Now()
			readUntilClosed(network.dial("192.0.2.11"))
			if d := time.Since(begin); d != handshakeTimeout {
				t.Errorf("closed after %s", d)
			}
			e := rec.next(t)
			if e.Err == nil {
				t.Error("the event has no error")
			}
			e.Err = nil
			want := observe.Event{Operation: observe.OpConnection, Result: observe.ResultFailed,
				Reason: observe.ReasonHandshake, Node: "node-1", Source: netip.MustParseAddr("192.0.2.11")}
			if e != want {
				t.Errorf("got event %+v, want %+v", e, want)
			}
		})
	})

	t.Run("nothing after the handshake", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			network, rec, stop := start(t, fullSlot(t))
			defer stop()
			begin := time.Now()
			readUntilClosed(handshakeAsClient(t, network.dial("192.0.2.11")))
			if d := time.Since(begin); d > requestTimeout {
				t.Errorf("closed after %s", d)
			}
			rec.none(t)
		})
	})

	t.Run("no request", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			network, rec, stop := start(t, fullSlot(t))
			defer stop()
			conn := network.client(t)
			defer conn.Close()
			conn.Connect()
			synctest.Wait()
			if n := network.open(); n != 1 {
				t.Fatalf("%d connections are open", n)
			}
			time.Sleep(requestTimeout)
			synctest.Wait()
			if n := network.open(); n != 0 {
				t.Errorf("%d connections are open", n)
			}
			rec.none(t)
		})
	})

	t.Run("request without a body", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			network, rec, stop := start(t, fullSlot(t))
			defer stop()
			conn := network.client(t)
			defer conn.Close()
			begin := time.Now()
			stream, err := conn.NewStream(t.Context(), &grpc.StreamDesc{ClientStreams: true}, kms.KMSService_Unseal_FullMethodName)
			if err != nil {
				t.Fatal(err)
			}
			if err := stream.RecvMsg(&kms.Response{}); status.Code(err) != codes.Unavailable {
				t.Errorf("got %v", err)
			}
			if d := time.Since(begin); d != requestTimeout {
				t.Errorf("closed after %s", d)
			}
			if e := rec.next(t); e.Operation != observe.OpUnseal || e.Result != observe.ResultFailed {
				t.Errorf("wrong event: %+v", e)
			}
		})
	})

	// Without a change of the source, only the time limit ends a request that found no key.
	t.Run("no key", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			network, rec, stop := start(t, noKey{fullSlot(t)})
			defer stop()
			conn := network.client(t)
			defer conn.Close()
			begin := time.Now()
			_, err := kms.NewKMSServiceClient(conn).Seal(t.Context(),
				&kms.Request{NodeUuid: uuid1.String(), Data: passphrase})
			if status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), masterkey.ErrNoKey.Error()) {
				t.Errorf("got %v, want a closed connection and no answer", err)
			}
			if d := time.Since(begin); d != requestTimeout {
				t.Errorf("closed after %s", d)
			}
			if e := rec.next(t); e.Result != observe.ResultFailed {
				t.Errorf("wrong event: %+v", e)
			}
		})
	})
}

type noKey struct{ *masterkey.Slot }

func (noKey) UseNode(uuid.UUID, func(masterkey.NodeKey) error) error { return masterkey.ErrNoKey }

// slowUse waits before it lends the key, and reports how many handlers have got that far.
type slowUse struct {
	*masterkey.Slot
	entered chan struct{}
	release chan struct{}
}

func (s slowUse) UseNode(node uuid.UUID, f func(masterkey.NodeKey) error) error {
	s.entered <- struct{}{}
	<-s.release
	return s.Slot.UseNode(node, f)
}

func TestStreamLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const requests = 2 * maxStreams
		keys := slowUse{fullSlot(t), make(chan struct{}, requests), make(chan struct{})}
		network := &memoryNetwork{}
		stop := run(t, network.listen, inventory("192.0.2.11"), keys, newRecorder())
		defer stop()
		synctest.Wait()
		conn := network.client(t)
		defer conn.Close()

		failed := make(chan error, requests)
		for range requests {
			go func() {
				_, err := kms.NewKMSServiceClient(conn).Seal(t.Context(),
					&kms.Request{NodeUuid: uuid1.String(), Data: passphrase})
				failed <- err
			}()
		}
		synctest.Wait()
		if n := len(keys.entered); n != maxStreams {
			t.Errorf("%d requests are handled at the same time", n)
		}
		close(keys.release)
		for range requests {
			if err := <-failed; err != nil {
				t.Error(err)
			}
		}
	})
}

// readUntilClosed returns the number of bytes that arrived before the end of the connection.
func readUntilClosed(c net.Conn) int {
	total := 0
	for buf := make([]byte, 1024); ; {
		n, err := c.Read(buf)
		total += n
		if err != nil {
			c.Close()
			return total
		}
	}
}

func handshakeAsClient(t *testing.T, c net.Conn) net.Conn {
	t.Helper()
	_, client := tlsPair()
	secure := tls.Client(c, client)
	if err := secure.Handshake(); err != nil {
		t.Fatal(err)
	}
	return secure
}

// memoryNetwork connects to the last listener that listen has created.
type memoryNetwork struct {
	mu       sync.Mutex
	listener *memoryListener
	conns    []*memoryConn
}

func (n *memoryNetwork) listen() (net.Listener, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.listener = &memoryListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	return n.listener, nil
}

// dial returns nil if the port is closed.
func (n *memoryNetwork) dial(source string) net.Conn {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.listener == nil {
		return nil
	}
	near, far := net.Pipe()
	address := net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(source), 50000))
	server := &memoryConn{Conn: far, remote: address, closed: make(chan struct{})}
	select {
	case n.listener.conns <- server:
		n.conns = append(n.conns, server)
		return near
	case <-n.listener.closed:
		return nil
	}
}

// open counts the connections that the server has not closed.
func (n *memoryNetwork) open() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	open := 0
	for _, c := range n.conns {
		select {
		case <-c.closed:
		default:
			open++
		}
	}
	return open
}

// client returns a gRPC client that connects from the address of node-1.
func (n *memoryNetwork) client(t *testing.T) *grpc.ClientConn {
	t.Helper()
	_, client := tlsPair()
	conn, err := grpc.NewClient("passthrough:///"+serverName,
		grpc.WithTransportCredentials(credentials.NewTLS(client)),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			if c := n.dial("192.0.2.11"); c != nil {
				return c, nil
			}
			return nil, errors.New("connection refused")
		}))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

type memoryListener struct {
	conns  chan net.Conn
	once   sync.Once
	closed chan struct{}
}

func (l *memoryListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *memoryListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *memoryListener) Addr() net.Addr { return &net.TCPAddr{} }

type memoryConn struct {
	net.Conn
	remote net.Addr
	once   sync.Once
	closed chan struct{}
}

func (c *memoryConn) RemoteAddr() net.Addr { return c.remote }

func (c *memoryConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}
