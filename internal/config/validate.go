package config

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"uuid"

	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
)

var (
	// Names become labels of metrics and part of log lines.
	validName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$`)
	// The last label must start with a letter, so that an IP address is not taken for a name.
	validServerName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// CheckServerName reports whether name can be the serverName of a configuration.
func CheckServerName(name string) error {
	if len(name) > 253 || !validServerName.MatchString(name) {
		return fmt.Errorf("%q is not a DNS name in lower case without a final dot", name)
	}
	return nil
}

// validate returns all problems at once, so that a new file does not have to be corrected one error at a time.
func (c *Config) validate() error {
	var v validator

	if c.KeyID == (masterkey.ID{}) {
		v.failf("keyID is missing")
	}
	if err := CheckServerName(c.ServerName); err != nil {
		v.failf("serverName: %w", err)
	}
	p := c.Ports
	if p.KMS == 0 || p.Control == 0 || p.Metrics == 0 {
		v.failf("ports: kms, control and metrics are required")
	} else if p.KMS == p.Control || p.KMS == p.Metrics || p.Control == p.Metrics {
		v.failf("ports: kms, control and metrics must differ")
	}

	if len(c.Nodes) == 0 {
		v.failf("nodes is empty")
	}
	for i, n := range c.Nodes {
		where := fmt.Sprintf("nodes[%d]", i)
		v.name(where, n.Name)
		if n.UUID == uuid.Nil() || n.UUID == uuid.Max() {
			v.failf("%s: uuid is missing, or %s, which does not identify a machine", where, n.UUID)
		}
		v.unique(where, "uuid", n.UUID.String())
		if len(n.Addresses) == 0 {
			v.failf("%s: addresses is empty", where)
		}
		v.addresses(where, n.Addresses)
	}

	if len(c.RescueAddresses) == 0 {
		v.failf("rescueAddresses is empty")
	}
	v.addresses("rescueAddresses", c.RescueAddresses)

	for i, cl := range c.Clients {
		where := fmt.Sprintf("clients[%d]", i)
		v.name(where, cl.Name)
		if cl.Role != RoleAdmin && cl.Role != RoleAlarm {
			v.failf("%s: role %q is neither %s nor %s", where, cl.Role, RoleAdmin, RoleAlarm)
		}
		if cl.Fingerprint == (Fingerprint{}) {
			v.failf("%s: sha256 is missing", where)
		}
		v.unique(where, "sha256", cl.Fingerprint.String())
	}
	return errors.Join(v.errs...)
}

type validator struct {
	errs []error
	seen map[string]string // kind and value to the entry that has it
}

func (v *validator) failf(format string, args ...any) {
	v.errs = append(v.errs, fmt.Errorf(format, args...))
}

// unique fails if the same kind of value was seen before.
func (v *validator) unique(where, kind, value string) {
	key := kind + " " + value
	if first, ok := v.seen[key]; ok {
		v.failf("%s: %s is already used by %s", where, key, first)
		return
	}
	if v.seen == nil {
		v.seen = make(map[string]string)
	}
	v.seen[key] = where
}

func (v *validator) name(where, name string) {
	if !validName.MatchString(name) {
		v.failf("%s: name %q is empty or contains other characters than letters, digits, dot, dash and underscore", where, name)
	}
	v.unique(where, "name", name)
}

func (v *validator) addresses(where string, addrs []netip.Addr) {
	for _, a := range addrs {
		if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" {
			v.failf("%s: %q is not the address of a machine", where, a)
		}
		v.unique(where, "address", a.String())
	}
}
