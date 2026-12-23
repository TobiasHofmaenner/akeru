// Package pki creates certificates, reads them again when their files change, and decides which certificates are
// accepted on both sides of a connection.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
)

// Kind is the usage of a certificate that the authority issues.
type Kind string

// The kinds. Admin and alarm certificates are self-signed, see NewClient.
const (
	KindPeer   Kind = "peer"   // server and client
	KindRescue Kind = "rescue" // server only
)

const (
	caValidity   = 10 * 365 * 24 * time.Hour
	leafValidity = 365 * 24 * time.Hour
	// A new certificate is already valid on a machine whose clock is a little behind.
	backdate = time.Hour
)

const (
	pemCertificate = "CERTIFICATE"
	pemPrivateKey  = "PRIVATE KEY"
)

// NewCA creates a certificate authority with critical name constraints for serverName. Like all functions that create
// something here, it returns PEM.
func NewCA(serverName string, now time.Time) (cert, key []byte, err error) {
	if serverName == "" {
		return nil, nil, errors.New("create the authority: the server name is empty") // as a constraint it would permit all names
	}
	_, cert, key, err = create(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "Akeru CA"},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,

		// Nodes trust this authority for all their connections, so it must not be able to vouch for anything else.
		PermittedDNSDomainsCritical: true, // applies to both constraints
		PermittedDNSDomains:         []string{serverName},
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}, nil, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("create the authority: %w", err)
	}
	return cert, key, nil
}

// Issue creates a certificate for serverName that is signed by the given authority. If caCert contains several
// certificates, the one that belongs to caKey signs.
func Issue(caCert, caKey []byte, kind Kind, serverName string, now time.Time) (cert, key []byte, err error) {
	usage := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	switch kind {
	case KindPeer:
		usage = append(usage, x509.ExtKeyUsageClientAuth)
	case KindRescue:
	default:
		return nil, nil, fmt.Errorf("the authority does not issue certificates of kind %q", kind)
	}
	authorities, err := parseAuthorities(caCert)
	if err != nil {
		return nil, nil, fmt.Errorf("certificate of the authority: %w", err)
	}
	signer, err := parseKey(caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("key of the authority: %w", err)
	}
	i := slices.IndexFunc(authorities, func(c *x509.Certificate) bool {
		pub, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		return ok && pub.Equal(signer.Public())
	})
	if i < 0 {
		return nil, nil, errors.New("the key of the authority does not belong to its certificate")
	}

	leaf, cert, key, err := create(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "Akeru " + string(kind)},
		DNSNames:              []string{serverName},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(leafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           usage,
		BasicConstraintsValid: true,
	}, authorities[i], signer)
	if err != nil {
		return nil, nil, fmt.Errorf("issue a %s certificate: %w", kind, err)
	}
	// Refuse to hand out a certificate that nobody would accept, for example because the authority has expired or was
	// created for another server name.
	err = verifyServer([]*x509.Certificate{leaf}, newPool(authorities), serverName, now)
	if err != nil {
		return nil, nil, fmt.Errorf("the authority cannot issue a certificate for %q: %w", serverName, err)
	}
	return cert, key, nil
}

// NewClient creates a self-signed admin or alarm certificate. The fingerprint and the role belong in cluster.json.
func NewClient(name string, now time.Time) (cert, key []byte, fingerprint config.Fingerprint, err error) {
	leaf, cert, key, err := create(&x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(leafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}, nil, nil)
	if err != nil {
		return nil, nil, config.Fingerprint{}, fmt.Errorf("create a client certificate: %w", err)
	}
	return cert, key, sha256.Sum256(leaf.Raw), nil
}

// create makes a new key and a certificate for it. Without a parent the certificate is self-signed.
func create(template, parent *x509.Certificate, signer crypto.Signer) (cert *x509.Certificate, certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	if parent == nil {
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	return cert,
		pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: keyDER}), nil
}

// CheckAuthorities reports whether data can be used as ca.crt.
func CheckAuthorities(data []byte) error {
	_, err := parseAuthorities(data)
	return err
}

// parseAuthorities reads all certificates of a ca.crt.
func parseAuthorities(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != pemCertificate {
			return nil, fmt.Errorf("contains a PEM block of type %q", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		// x509 trusts every certificate in a pool of roots, also one that is no authority.
		if !c.BasicConstraintsValid || !c.IsCA {
			return nil, fmt.Errorf("%q is not the certificate of an authority", c.Subject)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("contains no certificate")
	}
	return certs, nil
}

func parseKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != pemPrivateKey {
		return nil, fmt.Errorf("contains no PEM block of type %q", pemPrivateKey)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("a key of type %T cannot sign", key)
	}
	return signer, nil
}
