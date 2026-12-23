// Package config reads cluster.json, the configuration that all instances and akeructl share. It contains only public
// data.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"uuid"

	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
)

// Names of the files in the directory given with --dir.
const (
	ClusterFile = "cluster.json"
	CACert      = "ca.crt"
	CAKey       = "ca.key"
	PeerCert    = "tls.crt"
	PeerKey     = "tls.key"
	ClientCert  = "client.crt"
	ClientKey   = "client.key"
	RescueCert  = "rescue.crt"
	RescueKey   = "rescue.key"
)

// Config is the content of cluster.json.
type Config struct {
	KeyID           masterkey.ID `json:"keyID"`
	ServerName      string       `json:"serverName"`
	Ports           Ports        `json:"ports"`
	Nodes           []Node       `json:"nodes"`
	RescueAddresses []netip.Addr `json:"rescueAddresses"`
	Clients         []Client     `json:"clients"`

	hash string
}

// Ports are the TCP ports of every instance.
type Ports struct {
	KMS     uint16 `json:"kms"`
	Control uint16 `json:"control"`
	Metrics uint16 `json:"metrics"`
}

// Node is one entry of the inventory. Addresses holds every address from which the node may connect. The first one is
// used to reach its instance.
type Node struct {
	Name      string       `json:"name"`
	UUID      uuid.UUID    `json:"uuid"`
	Addresses []netip.Addr `json:"addresses"`
}

// Client is a certificate that may use the control API.
type Client struct {
	Name        string      `json:"name"`
	Role        Role        `json:"role"`
	Fingerprint Fingerprint `json:"sha256"`
}

// Role decides what a client of the control API may do.
type Role string

// RolePeer follows from the certificate authority and cannot be given to a client in the configuration.
const (
	RoleAdmin Role = "admin"
	RoleAlarm Role = "alarm"
	RolePeer  Role = "peer"
)

// Fingerprint is the SHA-256 of a certificate in DER form.
type Fingerprint [sha256.Size]byte

// String returns 64 hexadecimal digits in lower case.
func (f Fingerprint) String() string {
	return hex.EncodeToString(f[:])
}

// MarshalText returns 64 hexadecimal digits in lower case.
func (f Fingerprint) MarshalText() ([]byte, error) {
	return []byte(f.String()), nil
}

// UnmarshalText reads 64 hexadecimal digits.
func (f *Fingerprint) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != len(f) {
		return fmt.Errorf("a fingerprint has %d hexadecimal digits", 2*len(f))
	}
	copy(f[:], b)
	return nil
}

// Load reads and validates cluster.json in dir.
func Load(dir string) (*Config, error) {
	name := filepath.Join(dir, ClusterFile)
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return c, nil
}

// Parse decodes and validates the content of cluster.json. Unknown and repeated fields are errors, and names of fields are
// case sensitive.
func Parse(data []byte) (*Config, error) {
	c := new(Config)
	if err := json.Unmarshal(data, c, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	// The same address has two forms, and connections can arrive in either. Only one of them is used from here on.
	for _, n := range c.Nodes {
		unmap(n.Addresses)
	}
	unmap(c.RescueAddresses)
	if err := c.validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	c.hash = hex.EncodeToString(sum[:])
	return c, nil
}

func unmap(addrs []netip.Addr) {
	for i, a := range addrs {
		addrs[i] = a.Unmap()
	}
}

// Hash returns the SHA-256 of the file as 64 hexadecimal digits.
func (c *Config) Hash() string {
	return c.hash
}

// NodeByAddress returns the node that may connect from addr.
func (c *Config) NodeByAddress(addr netip.Addr) (Node, bool) {
	addr = addr.Unmap()
	for _, n := range c.Nodes {
		for _, a := range n.Addresses {
			if a == addr {
				return n, true
			}
		}
	}
	return Node{}, false
}

// NodeByUUID returns the node with the given UUID.
func (c *Config) NodeByUUID(id uuid.UUID) (Node, bool) {
	for _, n := range c.Nodes {
		if n.UUID == id {
			return n, true
		}
	}
	return Node{}, false
}

// UUIDs returns the UUIDs of all nodes.
func (c *Config) UUIDs() []uuid.UUID {
	var ids []uuid.UUID
	for _, n := range c.Nodes {
		ids = append(ids, n.UUID)
	}
	return ids
}

// ControlAddress returns where the control API of the instance on n listens.
func (c *Config) ControlAddress(n Node) netip.AddrPort {
	return netip.AddrPortFrom(n.Addresses[0], c.Ports.Control)
}

// Self returns the node that has one of the given local addresses. It is an error if this is not exactly one node.
func (c *Config) Self(local []netip.Addr) (Node, error) {
	var self Node
	for _, addr := range local {
		n, ok := c.NodeByAddress(addr)
		switch {
		case !ok || n.Name == self.Name:
			continue
		case self.Name != "":
			return Node{}, fmt.Errorf("both %s and %s have an address of this machine", self.Name, n.Name)
		}
		self = n
	}
	if self.Name == "" {
		return Node{}, errors.New("no node in the configuration has an address of this machine")
	}
	return self, nil
}

// LocalAddresses returns the addresses of all network interfaces of this machine.
func LocalAddresses() ([]netip.Addr, error) {
	networks, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("list the local addresses: %w", err)
	}
	var addrs []netip.Addr
	for _, n := range networks {
		prefix, err := netip.ParsePrefix(n.String())
		if err != nil {
			return nil, fmt.Errorf("list the local addresses: %w", err)
		}
		addrs = append(addrs, prefix.Addr().Unmap())
	}
	return addrs, nil
}
