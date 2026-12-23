package pki

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/TobiasHofmaenner/akeru/internal/config"
)

// Identity is a verified client of the control API.
type Identity struct {
	Role        config.Role
	Name        string // from cluster.json, empty for a peer
	Fingerprint config.Fingerprint
}

// Authorizer decides who the client of a control connection is.
type Authorizer struct {
	store   *Store
	clients map[config.Fingerprint]config.Client
}

// NewAuthorizer returns an authorizer for the authorities in s and the clients in cluster.json.
func NewAuthorizer(s *Store, clients []config.Client) *Authorizer {
	a := &Authorizer{store: s, clients: make(map[config.Fingerprint]config.Client)}
	for _, c := range clients {
		a.clients[c.Fingerprint] = c
	}
	return a
}

// maxChain is the largest size of the certificates of a client in bytes. crypto/tls accepts 256 KiB, and the text that
// crypto/x509 returns for a refused chain can contain names from it several times.
const maxChain = 16 << 10

// Identify verifies the client certificate completely (6.5) and does not rely on an earlier check.
//
// The list identifies a certificate by its complete encoding, and its holder can change the signature without making it
// invalid. So nothing follows from an entry for a certificate that is not listed: it has to pass all checks of a peer.
//
// With an error, the identity contains only the fingerprint, if there is a certificate. It is meant for the audit log.
func (a *Authorizer) Identify(cs tls.ConnectionState) (Identity, error) {
	if len(cs.PeerCertificates) == 0 {
		return Identity{}, errors.New("the client has no certificate")
	}
	size := 0
	for _, c := range cs.PeerCertificates {
		size += len(c.Raw)
	}
	leaf := cs.PeerCertificates[0]
	id := Identity{Fingerprint: sha256.Sum256(leaf.Raw)}
	if size > maxChain {
		return id, fmt.Errorf("the certificates of the client have %d bytes, at most %d are accepted", size, maxChain)
	}

	if c, ok := a.clients[id.Fingerprint]; ok {
		if now := a.store.now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return id, fmt.Errorf("the certificate of %s is outside its validity", c.Name)
		}
		id.Role, id.Name = c.Role, c.Name
		return id, nil
	}
	if err := a.store.verifyPeer(cs.PeerCertificates); err != nil {
		return id, fmt.Errorf("the client certificate is neither listed nor that of a peer: %w", err)
	}
	id.Role = config.RolePeer
	return id, nil
}

// The configurations below check the other side in VerifyConnection. It also runs when a session is resumed, and it sees
// the current authorities, while RootCAs and ClientCAs are fixed when a configuration is created.

// KMSServer returns the configuration of the KMS port. It asks for no client certificate.
func KMSServer(s *Store) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		Time:       s.now,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.certificate(), nil
		},
	}
}

// ControlServer returns the configuration of the control API. A handshake fails unless a identifies the client, also when
// a session is resumed.
func ControlServer(s *Store, a *Authorizer) *tls.Config {
	c := KMSServer(s)
	c.ClientAuth = tls.RequireAnyClientCert // "any", because Identify decides
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		_, err := a.Identify(cs)
		return err
	}
	return c
}

// ControlClient returns the configuration for connections to the control API. It accepts only a server with the certificate
// of a peer. The holder of a rescue certificate never receives a master key.
func ControlClient(s *Store) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		Time:       s.now,
		ServerName: s.serverName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return s.certificate(), nil
		},
		InsecureSkipVerify: true, //nolint:gosec // only the checks of crypto/tls itself, VerifyConnection replaces all of them
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the server has no certificate")
			}
			if err := s.verifyPeer(cs.PeerCertificates); err != nil {
				return fmt.Errorf("the server certificate is not accepted: %w", err)
			}
			return nil
		},
	}
}
