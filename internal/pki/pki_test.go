package pki

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
)

const serverName = "keys.example.onion"

var start = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

// pair is a certificate file with its key file.
type pair struct{ cert, key []byte }

func newCA(t *testing.T) pair {
	t.Helper()
	cert, key, err := NewCA(serverName, start)
	if err != nil {
		t.Fatal(err)
	}
	return pair{cert, key}
}

func (ca pair) issue(t *testing.T, kind Kind) pair {
	t.Helper()
	cert, key, err := Issue(ca.cert, ca.key, kind, serverName, start)
	if err != nil {
		t.Fatal(err)
	}
	return pair{cert, key}
}

// sign issues a certificate that Issue would not create.
func (ca pair) sign(t *testing.T, template x509.Certificate) pair {
	t.Helper()
	signer, err := parseKey(ca.key)
	if err != nil {
		t.Fatal(err)
	}
	template.Subject = pkix.Name{CommonName: "test"}
	template.BasicConstraintsValid = true
	if template.NotAfter.IsZero() {
		template.NotAfter = start.Add(leafValidity)
	}
	_, cert, key, err := create(&template, parse(t, ca.cert), signer)
	if err != nil {
		t.Fatal(err)
	}
	return pair{cert, key}
}

func newClient(t *testing.T) (pair, config.Fingerprint) {
	t.Helper()
	cert, key, fingerprint, err := NewClient("operator", start)
	if err != nil {
		t.Fatal(err)
	}
	return pair{cert, key}, fingerprint
}

// parse returns the first certificate.
func parse(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("no PEM block")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func write(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func wantError(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Errorf("got error %v, want one with %q", err, text)
	}
}

func TestNewCA(t *testing.T) {
	ca := newCA(t)
	c := parse(t, ca.cert)
	if !c.IsCA || c.KeyUsage != x509.KeyUsageCertSign {
		t.Errorf("not an authority: %+v", c)
	}
	if !c.PermittedDNSDomainsCritical {
		t.Error("the name constraints are not critical")
	}
	if len(c.PermittedDNSDomains) != 1 || c.PermittedDNSDomains[0] != serverName {
		t.Errorf("permits %v", c.PermittedDNSDomains)
	}
	if len(c.ExcludedIPRanges) != 2 {
		t.Errorf("excludes %v", c.ExcludedIPRanges)
	}
	if _, _, err := NewCA("", start); err == nil {
		t.Error("an authority without a server name would be valid for all names")
	}
	if _, _, err := NewCA(serverName+".", start); err == nil {
		t.Error("a constraint with a final dot is not valid")
	}
}

// TestNameConstraints checks what a node sees that trusts the authority for all its connections.
func TestNameConstraints(t *testing.T) {
	ca := newCA(t)
	roots := newPool([]*x509.Certificate{parse(t, ca.cert)})
	tests := []struct {
		name string
		dns  []string
		ip   []net.IP
		ok   bool
	}{
		{name: "server name", dns: []string{serverName}, ok: true},
		{name: "another name", dns: []string{"registry.example"}},
		{name: "server name and another name", dns: []string{serverName, "registry.example"}},
		{name: "IPv4", ip: []net.IP{net.ParseIP("192.0.2.1").To4()}},
		{name: "IPv6", ip: []net.IP{net.ParseIP("2001:db8::1")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leaf := parse(t, ca.sign(t, x509.Certificate{DNSNames: tt.dns, IPAddresses: tt.ip}).cert)
			err := verify([]*x509.Certificate{leaf}, roots, x509.ExtKeyUsageServerAuth, start)
			if (err == nil) != tt.ok {
				t.Errorf("got %v", err)
			}
		})
	}
}

func TestIssue(t *testing.T) {
	ca := newCA(t)
	peer, rescue := parse(t, ca.issue(t, KindPeer).cert), parse(t, ca.issue(t, KindRescue).cert)
	if len(peer.ExtKeyUsage) != 2 || peer.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || peer.ExtKeyUsage[1] != x509.ExtKeyUsageClientAuth {
		t.Errorf("usage of a peer: %v", peer.ExtKeyUsage)
	}
	if len(rescue.ExtKeyUsage) != 1 || rescue.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("usage of rescue: %v", rescue.ExtKeyUsage)
	}
	for _, c := range []*x509.Certificate{peer, rescue} {
		if c.IsCA || len(c.DNSNames) != 1 || c.DNSNames[0] != serverName {
			t.Errorf("got %+v", c)
		}
	}
}

// During the replacement of an authority, ca.crt contains the old and the new one in any order.
func TestIssueWithSeveralAuthorities(t *testing.T) {
	first, second := newCA(t), newCA(t)
	both := append(append([]byte{}, first.cert...), second.cert...)
	for _, ca := range []pair{first, second} {
		cert, _, err := Issue(both, ca.key, KindPeer, serverName, start)
		if err != nil {
			t.Fatal(err)
		}
		if err := parse(t, cert).CheckSignatureFrom(parse(t, ca.cert)); err != nil {
			t.Error(err)
		}
	}
}

func TestIssueFails(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	rescue := ca.issue(t, KindRescue)
	badKey := pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: []byte("x")})
	badCert := pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: []byte("x")})
	tests := []struct {
		name       string
		cert, key  []byte
		kind       Kind
		serverName string
		now        time.Time
		want       string
	}{
		{"kind", ca.cert, ca.key, "admin", serverName, start, "does not issue"},
		{"other name than the authority", ca.cert, ca.key, KindPeer, "other.example", start, "not permitted"},
		{"empty name", ca.cert, ca.key, KindPeer, "", start, "cannot issue"},
		{"expired authority", ca.cert, ca.key, KindPeer, serverName, start.Add(caValidity + time.Hour), "expired"},
		{"key of another authority", ca.cert, other.key, KindPeer, serverName, start, "does not belong"},
		{"no certificate", nil, ca.key, KindPeer, serverName, start, "contains no certificate"},
		{"key as certificate", ca.key, ca.key, KindPeer, serverName, start, "PEM block of type"},
		{"broken certificate", badCert, ca.key, KindPeer, serverName, start, "certificate of the authority"},
		{"not an authority", rescue.cert, rescue.key, KindPeer, serverName, start, "is not the certificate of an authority"},
		{"no key", ca.cert, nil, KindPeer, serverName, start, "contains no PEM block"},
		{"broken key", ca.cert, badKey, KindPeer, serverName, start, "key of the authority"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert, key, err := Issue(tt.cert, tt.key, tt.kind, tt.serverName, tt.now)
			wantError(t, err, tt.want)
			if cert != nil || key != nil {
				t.Error("returned a certificate in spite of the error")
			}
		})
	}
}

func TestNewClient(t *testing.T) {
	client, fingerprint := newClient(t)
	c := parse(t, client.cert)
	if fingerprint != sha256.Sum256(c.Raw) {
		t.Error("the fingerprint is not that of the certificate")
	}
	if c.IsCA || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || c.Subject.CommonName != "operator" {
		t.Errorf("got %+v", c)
	}
	if _, err := tls.X509KeyPair(client.cert, client.key); err != nil {
		t.Error(err)
	}
}
