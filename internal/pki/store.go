package pki

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
)

// Store holds the trusted authorities and one certificate with its key, as read from files. The TLS configurations below
// always use the current content of the store.
type Store struct {
	dir, certFile, keyFile string
	serverName             string
	now                    func() time.Time
	current                atomic.Pointer[content]
}

// content is never changed, only replaced as a whole, so that authorities and certificate always belong together.
type content struct {
	roots  *x509.CertPool
	cert   *tls.Certificate
	expiry map[string]time.Time
}

// Open reads ca.crt and the given certificate and key files (names from package config) from dir. serverName is the one from
// cluster.json. An expired certificate is not an error here, because it can be replaced while the program runs.
func Open(dir, certFile, keyFile, serverName string, now func() time.Time) (*Store, error) {
	s := &Store{dir: dir, certFile: certFile, keyFile: keyFile, serverName: serverName, now: now}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload reads the files again. If they are not usable together, or if the others would not accept the certificate for its
// purpose, it returns an error and the store keeps its content.
func (s *Store) Reload() error {
	caName, certName := filepath.Join(s.dir, config.CACert), filepath.Join(s.dir, s.certFile)
	caPEM, err := os.ReadFile(caName)
	if err != nil {
		return err
	}
	authorities, err := parseAuthorities(caPEM)
	if err != nil {
		return fmt.Errorf("%s: %w", caName, err)
	}
	cert, err := tls.LoadX509KeyPair(certName, filepath.Join(s.dir, s.keyFile))
	if err != nil {
		return fmt.Errorf("load %s with %s: %w", certName, s.keyFile, err)
	}
	chain := []*x509.Certificate{cert.Leaf}
	for _, der := range cert.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("%s: %w", certName, err)
		}
		chain = append(chain, c)
	}

	roots := newPool(authorities)
	if s.certFile != config.ClientCert { // admin and alarm certificates are self-signed
		at := s.now()
		if at.After(cert.Leaf.NotAfter) {
			at = cert.Leaf.NotAfter // see Open
		}
		check := verifyServer
		if s.certFile == config.PeerCert {
			check = verifyPeer
		}
		if err := check(chain, roots, s.serverName, at); err != nil {
			return fmt.Errorf("%s cannot be used with %s and the server name %s: %w", certName, config.CACert, s.serverName, err)
		}
	}
	s.current.Store(&content{roots: roots, cert: &cert, expiry: map[string]time.Time{
		config.CACert: earliestExpiry(authorities),
		s.certFile:    earliestExpiry(chain),
	}})
	return nil
}

// Expiry returns the end of validity by file name. For a file with several certificates it is the earliest one. The
// caller must not change the map.
func (s *Store) Expiry() map[string]time.Time {
	return s.current.Load().expiry
}

func (s *Store) certificate() *tls.Certificate {
	return s.current.Load().cert
}

// verifyPeer checks a certificate and its chain, as received from the other side, against the current authorities.
func (s *Store) verifyPeer(chain []*x509.Certificate) error {
	return verifyPeer(chain, s.current.Load().roots, s.serverName, s.now())
}

// verifyPeer checks what makes a certificate that of a peer (6.5): it is valid as a server and as a client, and carries the
// server name. Nothing less is enough on either side of a connection. A certificate that an authority has signed only for
// clients, for example for an alarm, therefore never becomes a peer.
func verifyPeer(chain []*x509.Certificate, roots *x509.CertPool, serverName string, at time.Time) error {
	if err := verifyServer(chain, roots, serverName, at); err != nil {
		return err
	}
	// A second call, because x509 accepts a certificate that has any one of several usages.
	if err := verify(chain, roots, x509.ExtKeyUsageClientAuth, at); err != nil {
		return fmt.Errorf("it is valid for a server, but is not that of a peer: %w", err)
	}
	return nil
}

func verifyServer(chain []*x509.Certificate, roots *x509.CertPool, serverName string, at time.Time) error {
	if err := verify(chain, roots, x509.ExtKeyUsageServerAuth, at); err != nil {
		return err
	}
	return chain[0].VerifyHostname(serverName)
}

// verify checks that chain[0] was issued by one of the roots, directly or through the other certificates in chain, and
// that all of them are valid at the given time and permit the usage.
func verify(chain []*x509.Certificate, roots *x509.CertPool, usage x509.ExtKeyUsage, at time.Time) error {
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: newPool(chain[1:]),
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{usage},
	})
	return err
}

func newPool(certs []*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool
}

func earliestExpiry(certs []*x509.Certificate) time.Time {
	end := certs[0].NotAfter
	for _, c := range certs[1:] {
		if c.NotAfter.Before(end) {
			end = c.NotAfter
		}
	}
	return end
}
