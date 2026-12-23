package pki

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
)

// connect makes one connection over loopback and returns the errors of both sides. The server sends one byte, so that the
// client learns whether its certificate was accepted, and gets the ticket to resume the session.
func connect(t *testing.T, server, client *tls.Config) (serverErr, clientErr error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Error(err)
		}
		_, err = tls.Server(c, server).Write([]byte{1})
		done <- err
	}()
	raw, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(raw, client)
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, clientErr = io.ReadFull(c, make([]byte, 1))
	c.Close()
	return <-done, clientErr
}

// presenting returns a client that accepts every server and shows the given certificate.
func presenting(t *testing.T, p pair) *tls.Config {
	t.Helper()
	cert, err := tls.X509KeyPair(p.cert, p.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{cert}}
}

func TestControlServer(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	client, clientPrint := newClient(t)
	unlisted, _ := newClient(t)
	clientAuth := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	signed := ca.sign(t, x509.Certificate{ExtKeyUsage: clientAuth})
	intermediate := ca.sign(t, x509.Certificate{IsCA: true, KeyUsage: x509.KeyUsageCertSign})
	bothUsages := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	names := []string{serverName}
	below := intermediate.sign(t, x509.Certificate{ExtKeyUsage: bothUsages, DNSNames: names})
	withChain := pair{append(append([]byte{}, below.cert...), intermediate.cert...), below.key}
	serverOnly := intermediate.sign(t, x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: names})
	serverOnly.cert = append(serverOnly.cert, intermediate.cert...)
	large := ca.sign(t, x509.Certificate{ExtKeyUsage: bothUsages, DNSNames: names, EmailAddresses: []string{strings.Repeat("a", maxChain)}})

	admin := config.Client{Name: "operator", Role: config.RoleAdmin, Fingerprint: clientPrint}
	alarm := config.Client{Name: "alarm", Role: config.RoleAlarm, Fingerprint: clientPrint}
	signedAlarm := config.Client{Name: "signed", Role: config.RoleAlarm, Fingerprint: fingerprint(t, signed)}

	tests := []struct {
		name    string
		show    pair
		clients []config.Client
		after   time.Duration
		role    config.Role // empty: refused
	}{
		{name: "peer", show: ca.issue(t, KindPeer), role: config.RolePeer},
		{name: "expired peer", show: ca.issue(t, KindPeer), after: leafValidity + time.Hour},
		{name: "peer of another authority", show: other.issue(t, KindPeer)},
		{name: "rescue", show: ca.issue(t, KindRescue)},
		{name: "admin", show: client, clients: []config.Client{admin}, role: config.RoleAdmin},
		{name: "alarm", show: client, clients: []config.Client{alarm}, role: config.RoleAlarm},
		{name: "listed but expired", show: client, clients: []config.Client{admin}, after: leafValidity + time.Hour},
		{name: "listed but not valid yet", show: client, clients: []config.Client{admin}, after: -2 * time.Hour},
		{name: "revoked entry", show: client},
		{name: "unlisted self-signed", show: unlisted, clients: []config.Client{admin}},
		{name: "below an intermediate", show: withChain, role: config.RolePeer},
		{name: "intermediate not sent", show: below},
		{name: "server only below an intermediate", show: serverOnly},

		{name: "larger than any certificate of Akeru", show: large},

		// An authority of the operator may also sign certificates for clients. They are never those of a peer: not without
		// their entry, and not with a signature that their holder has changed, so that the entry does not match any more.
		{name: "listed, signed by the authority", show: signed, clients: []config.Client{signedAlarm}, role: config.RoleAlarm},
		{name: "listed, with a changed signature", show: changeSignature(t, signed), clients: []config.Client{signedAlarm}},
		{name: "unlisted, signed by the authority", show: signed},
		{name: "unlisted, signed for clients with the server name", show: ca.sign(t, x509.Certificate{ExtKeyUsage: clientAuth, DNSNames: names})},
		{name: "unlisted, signed for servers", show: ca.sign(t, x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: names})},
		{name: "unlisted, signed for something else", show: ca.sign(t, x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, DNSNames: names})},
		{name: "unlisted, with both usages without a name", show: ca.sign(t, x509.Certificate{ExtKeyUsage: bothUsages})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := &clock{start}
			s := open(t, peerDir(t, ca, ca.issue(t, KindPeer)), now)
			a := NewAuthorizer(s, tt.clients)
			now.now = start.Add(tt.after)

			serverErr, clientErr := connect(t, ControlServer(s, a), presenting(t, tt.show))
			if ok := tt.role != ""; (serverErr == nil) != ok || (clientErr == nil) != ok {
				t.Errorf("server: %v, client: %v", serverErr, clientErr)
			}

			state := tls.ConnectionState{PeerCertificates: certificates(t, tt.show)}
			id, err := a.Identify(state)
			if (err == nil) != (tt.role != "") || id.Role != tt.role {
				t.Errorf("got %+v, %v", id, err)
			}
			if id.Fingerprint != fingerprint(t, tt.show) {
				t.Error("wrong fingerprint")
			}
			if wantName := tt.role != "" && tt.role != config.RolePeer; (id.Name != "") != wantName {
				t.Errorf("name %q", id.Name)
			}
		})
	}
}

func certificates(t *testing.T, p pair) []*x509.Certificate {
	t.Helper()
	cert, err := tls.X509KeyPair(p.cert, p.key)
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	for _, der := range cert.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	return certs
}

// changeSignature returns the same certificate with another valid signature. For an ECDSA signature (r, s), (r, n-s) is one too.
func changeSignature(t *testing.T, p pair) pair {
	t.Helper()
	old := parse(t, p.cert)
	var signature struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(old.Signature, &signature); err != nil {
		t.Fatal(err)
	}
	signature.S.Sub(elliptic.P256().Params().N, signature.S)
	value, err := asn1.Marshal(signature)
	if err != nil {
		t.Fatal(err)
	}
	var cert struct {
		Content   asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(old.Raw, &cert); err != nil {
		t.Fatal(err)
	}
	cert.Signature = asn1.BitString{Bytes: value, BitLength: 8 * len(value)}
	der, err := asn1.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	changed := pair{pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: der}), p.key}
	if fingerprint(t, changed) == fingerprint(t, p) || !bytes.Equal(parse(t, changed.cert).RawTBSCertificate, old.RawTBSCertificate) {
		t.Fatal("not another signature of the same certificate")
	}
	return changed
}

// The reason for a refused chain ends up in the log. It must not contain what an unknown client puts into certificates.
func TestLargeChain(t *testing.T) {
	s := anyStore(t)
	self := newCA(t)
	names := make([]string, 500)
	for i := range names {
		names[i] = fmt.Sprintf("%0100d.example", i)
	}
	large := self.sign(t, x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: names})
	large.cert = append(large.cert, self.cert...)
	id, err := NewAuthorizer(s, nil).Identify(tls.ConnectionState{PeerCertificates: certificates(t, large)})
	wantError(t, err, "at most 16384 are accepted")
	if len(err.Error()) > 200 {
		t.Errorf("the text has %d bytes", len(err.Error()))
	}
	if id.Fingerprint != fingerprint(t, large) {
		t.Error("the audit log needs the fingerprint")
	}
}

func fingerprint(t *testing.T, p pair) config.Fingerprint {
	t.Helper()
	return sha256.Sum256(certificates(t, p)[0].Raw)
}

func TestControlServerNeedsCertificate(t *testing.T) {
	ca := newCA(t)
	s := open(t, peerDir(t, ca, ca.issue(t, KindPeer)), &clock{start})
	a := NewAuthorizer(s, nil)
	if serverErr, _ := connect(t, ControlServer(s, a), &tls.Config{InsecureSkipVerify: true}); serverErr == nil {
		t.Error("accepted a client without a certificate")
	}
	if _, err := a.Identify(tls.ConnectionState{}); err == nil {
		t.Error("identified a client without a certificate")
	}
}

func TestVersions(t *testing.T) {
	ca := newCA(t)
	s := open(t, peerDir(t, ca, ca.issue(t, KindPeer)), &clock{start})
	client := ControlClient(s)
	client.MinVersion, client.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	for name, server := range map[string]*tls.Config{"kms": KMSServer(s), "control": ControlServer(s, NewAuthorizer(s, nil))} {
		if serverErr, _ := connect(t, server, client); serverErr == nil {
			t.Errorf("%s: accepted TLS 1.2", name)
		}
	}
}

func TestControlClient(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	clientAuth := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	names := []string{serverName}
	intermediate := ca.sign(t, x509.Certificate{IsCA: true, KeyUsage: x509.KeyUsageCertSign})
	below := intermediate.sign(t, x509.Certificate{
		DNSNames: names, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	})
	below.cert = append(below.cert, intermediate.cert...)
	selfSigned, _ := newClient(t)

	tests := []struct {
		name       string
		show       pair
		serverName string
		after      time.Duration
		want       string // empty: accepted
	}{
		{name: "peer", show: ca.issue(t, KindPeer), serverName: serverName},
		{name: "peer below an intermediate", show: below, serverName: serverName},
		{name: "rescue", show: ca.issue(t, KindRescue), serverName: serverName, want: "not that of a peer"},
		{name: "client only", show: ca.sign(t, x509.Certificate{DNSNames: names, ExtKeyUsage: clientAuth}), serverName: serverName, want: "incompatible key usage"},
		{name: "another authority", show: other.issue(t, KindPeer), serverName: serverName, want: "unknown authority"},
		{name: "self-signed", show: selfSigned, serverName: serverName, want: "unknown authority"},
		{name: "expired", show: ca.issue(t, KindPeer), serverName: serverName, after: leafValidity + time.Hour, want: "expired"},
		{name: "wrong server name", show: ca.issue(t, KindPeer), serverName: "other.example", want: "other.example"},
		{name: "empty server name", show: ca.issue(t, KindPeer), want: "not"},
		{name: "certificate without a name", show: ca.sign(t, x509.Certificate{}), serverName: serverName, want: "not valid for any names"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := &clock{start}
			s := clientStore(t, ca, tt.serverName, now)
			now.now = start.Add(tt.after)
			_, err := connect(t, presenting(t, tt.show), ControlClient(s))
			if tt.want != "" {
				wantError(t, err, tt.want)
			} else if err != nil {
				t.Error(err)
			}
		})
	}
	if err := ControlClient(anyStore(t)).VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Error("accepted a server without a certificate")
	}
}

// clientStore returns the store of an operator. It accepts any server name.
func clientStore(t *testing.T, ca pair, serverName string, now *clock) *Store {
	t.Helper()
	client, _ := newClient(t)
	dir := t.TempDir()
	write(t, dir, config.CACert, ca.cert)
	write(t, dir, config.ClientCert, client.cert)
	write(t, dir, config.ClientKey, client.key)
	s, err := Open(dir, config.ClientCert, config.ClientKey, serverName, now.Now)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func anyStore(t *testing.T) *Store {
	t.Helper()
	ca := newCA(t)
	return open(t, peerDir(t, ca, ca.issue(t, KindPeer)), &clock{start})
}

func TestKMSServer(t *testing.T) {
	ca := newCA(t)
	s := open(t, peerDir(t, ca, ca.issue(t, KindPeer)), &clock{start})
	// This is what Talos does: ordinary verification with the authority as a root.
	client := &tls.Config{
		ServerName: serverName,
		RootCAs:    newPool([]*x509.Certificate{parse(t, ca.cert)}),
		Time:       (&clock{start}).Now,
	}
	if serverErr, clientErr := connect(t, KMSServer(s), client); serverErr != nil || clientErr != nil {
		t.Errorf("server: %v, client: %v", serverErr, clientErr)
	}
}

// A resumed session carries the certificates of the first connection. crypto/tls does not verify them again by itself.
func TestResumedSession(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	// Ends before a session ticket does.
	short := ca.sign(t, x509.Certificate{
		DNSNames:    []string{serverName},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		NotAfter:    start.Add(time.Hour),
	})

	// replaceCA makes a store trust only the other authority.
	replaceCA := func(t *testing.T, s *Store) {
		peer := other.issue(t, KindPeer)
		write(t, s.dir, config.CACert, other.cert)
		write(t, s.dir, config.PeerCert, peer.cert)
		write(t, s.dir, config.PeerKey, peer.key)
		if err := s.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name                     string
		change                   func(t *testing.T, now *clock, server, client *Store)
		serverFails, clientFails bool
		resumed                  bool // the check runs on a session that is really resumed
	}{
		{"nothing changed", func(*testing.T, *clock, *Store, *Store) {}, false, false, true},
		{"expired", func(_ *testing.T, now *clock, _, _ *Store) { now.now = start.Add(2 * time.Hour) }, true, true, false},
		{"server trusts another authority", func(t *testing.T, _ *clock, server, _ *Store) { replaceCA(t, server) }, true, true, true},
		{"client trusts another authority", func(t *testing.T, _ *clock, _, client *Store) { replaceCA(t, client) }, true, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := &clock{start}
			server, client := open(t, peerDir(t, ca, short), now), open(t, peerDir(t, ca, short), now)
			serverConfig := ControlServer(server, NewAuthorizer(server, nil))
			clientConfig := ControlClient(client)
			clientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(1)
			var resumed bool
			check := serverConfig.VerifyConnection
			serverConfig.VerifyConnection = func(cs tls.ConnectionState) error {
				resumed = cs.DidResume
				return check(cs)
			}

			if serverErr, clientErr := connect(t, serverConfig, clientConfig); serverErr != nil || clientErr != nil {
				t.Fatalf("server: %v, client: %v", serverErr, clientErr)
			}
			tt.change(t, now, server, client)
			serverErr, clientErr := connect(t, serverConfig, clientConfig)
			if (serverErr != nil) != tt.serverFails || (clientErr != nil) != tt.clientFails {
				t.Errorf("server: %v, client: %v", serverErr, clientErr)
			}
			if resumed != tt.resumed {
				t.Errorf("resumed: %v", resumed)
			}
		})
	}
}
