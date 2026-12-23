package pki

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

// peerDir returns a directory with the files of an instance.
func peerDir(t *testing.T, ca, peer pair) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, config.CACert, ca.cert)
	write(t, dir, config.PeerCert, peer.cert)
	write(t, dir, config.PeerKey, peer.key)
	return dir
}

func open(t *testing.T, dir string, c *clock) *Store {
	t.Helper()
	s, err := Open(dir, config.PeerCert, config.PeerKey, serverName, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestExpiry(t *testing.T) {
	ca := newCA(t)
	early := ca.sign(t, x509.Certificate{IsCA: true, NotAfter: start.Add(time.Hour)})
	dir := peerDir(t, pair{cert: append(append([]byte{}, ca.cert...), early.cert...)}, ca.issue(t, KindPeer))
	got := open(t, dir, &clock{start}).Expiry()
	if len(got) != 2 {
		t.Errorf("got %v", got)
	}
	if want := start.Add(time.Hour); !got[config.CACert].Equal(want) {
		t.Errorf("%s ends at %s, want the earliest: %s", config.CACert, got[config.CACert], want)
	}
	if want := start.Add(leafValidity); !got[config.PeerCert].Equal(want) {
		t.Errorf("%s ends at %s, want %s", config.PeerCert, got[config.PeerCert], want)
	}
}

// A certificate that the others would refuse must not be taken over: neither at the start nor while the program runs.
func TestPurpose(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	server, client := x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth
	signed := func(name string, usage ...x509.ExtKeyUsage) pair {
		return ca.sign(t, x509.Certificate{DNSNames: []string{name}, ExtKeyUsage: usage})
	}
	const otherName = "sub." + serverName // the authority permits it
	tests := []struct {
		name         string
		cert         pair
		peer, rescue string // empty: usable as tls.crt, as rescue.crt
	}{
		{"peer", ca.issue(t, KindPeer), "", ""},
		{"rescue", ca.issue(t, KindRescue), "not that of a peer", ""},
		{"client only", signed(serverName, client), "incompatible key usage", "incompatible key usage"},
		{"peer with another name", signed(otherName, server, client), "is valid for " + otherName, "is valid for " + otherName},
		{"rescue with another name", signed(otherName, server), "is valid for " + otherName, "is valid for " + otherName},
		{"another authority", other.issue(t, KindPeer), "cannot be used with ca.crt", "cannot be used with ca.crt"},
	}
	for _, tt := range tests {
		for _, file := range []struct{ cert, key, want string }{
			{config.PeerCert, config.PeerKey, tt.peer},
			{config.RescueCert, config.RescueKey, tt.rescue},
		} {
			t.Run(tt.name+" as "+file.cert, func(t *testing.T) {
				dir := t.TempDir()
				write(t, dir, config.CACert, ca.cert)
				check := func(err error) {
					t.Helper()
					if file.want != "" {
						wantError(t, err, file.want)
					} else if err != nil {
						t.Error(err)
					}
				}
				write(t, dir, file.cert, tt.cert.cert)
				write(t, dir, file.key, tt.cert.key)
				_, err := Open(dir, file.cert, file.key, serverName, (&clock{start}).Now)
				check(err)

				good := ca.issue(t, KindPeer)
				write(t, dir, file.cert, good.cert)
				write(t, dir, file.key, good.key)
				s, err := Open(dir, file.cert, file.key, serverName, (&clock{start}).Now)
				if err != nil {
					t.Fatal(err)
				}
				write(t, dir, file.cert, tt.cert.cert)
				write(t, dir, file.key, tt.cert.key)
				check(s.Reload())
			})
		}
	}
}

func TestCheckAuthorities(t *testing.T) {
	ca := newCA(t)
	if err := CheckAuthorities(append(append([]byte{}, ca.cert...), newCA(t).cert...)); err != nil {
		t.Error(err)
	}
	wantError(t, CheckAuthorities(nil), "contains no certificate")
	wantError(t, CheckAuthorities(ca.issue(t, KindPeer).cert), "is not the certificate of an authority")
}

func TestOpen(t *testing.T) {
	ca := newCA(t)
	peer := ca.issue(t, KindPeer)

	t.Run("expired", func(t *testing.T) {
		// The program has to start, so that it can read a new certificate later and report the old one now.
		open(t, peerDir(t, ca, peer), &clock{start.Add(leafValidity + time.Hour)})
	})
	t.Run("self-signed client", func(t *testing.T) {
		client, _ := newClient(t)
		dir := t.TempDir()
		write(t, dir, config.CACert, ca.cert)
		write(t, dir, config.ClientCert, client.cert)
		write(t, dir, config.ClientKey, client.key)
		if _, err := Open(dir, config.ClientCert, config.ClientKey, serverName, (&clock{start}).Now); err != nil {
			t.Error(err)
		}
	})
	t.Run("missing files", func(t *testing.T) {
		if _, err := Open(t.TempDir(), config.PeerCert, config.PeerKey, serverName, (&clock{start}).Now); err == nil {
			t.Error("no error")
		}
	})
}

// A failed Reload must change nothing, and the next good one must replace everything.
func TestReload(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	peer, otherPeer := ca.issue(t, KindPeer), other.issue(t, KindPeer)
	brokenChain := append(append([]byte{}, peer.cert...), "-----BEGIN CERTIFICATE-----\neA==\n-----END CERTIFICATE-----\n"...)
	tests := []struct {
		name string
		file string
		data []byte
		want string
	}{
		{"empty authority", config.CACert, nil, "contains no certificate"},
		{"peer as authority", config.CACert, peer.cert, "is not the certificate of an authority"},
		{"another authority", config.CACert, other.cert, "cannot be used with ca.crt"},
		{"half written certificate", config.PeerCert, peer.cert[:100], "load"},
		{"certificate without its key", config.PeerCert, otherPeer.cert, "private key does not match"},
		{"broken chain", config.PeerCert, brokenChain, "tls.crt"},
		{"empty key", config.PeerKey, nil, "load"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := peerDir(t, ca, peer)
			s := open(t, dir, &clock{start})
			before := s.current.Load()

			write(t, dir, tt.file, tt.data)
			wantError(t, s.Reload(), tt.want)
			if s.current.Load() != before {
				t.Error("the content changed in spite of the error")
			}

			write(t, dir, config.CACert, other.cert)
			write(t, dir, config.PeerCert, otherPeer.cert)
			write(t, dir, config.PeerKey, otherPeer.key)
			if err := s.Reload(); err != nil {
				t.Fatal(err)
			}
			if !s.certificate().Leaf.Equal(parse(t, otherPeer.cert)) {
				t.Error("the new certificate is not used")
			}
		})
	}
}
