package config

import (
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"uuid"
)

func example(t testing.TB) string {
	t.Helper()
	data, err := os.ReadFile("testdata/cluster.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestLoad(t *testing.T) {
	c, err := Load("testdata")
	if err != nil {
		t.Fatal(err)
	}
	if c.KeyID.String() != "0123456789abcdef" || c.ServerName != "keys.example.onion" || c.Ports != (Ports{4050, 4051, 4052}) {
		t.Errorf("got %+v", c)
	}
	if len(c.Nodes) != 3 || len(c.RescueAddresses) != 1 || len(c.Clients) != 2 {
		t.Fatalf("got %+v", c)
	}
	if cl := c.Clients[1]; cl.Name != "intrusion-detection" || cl.Role != RoleAlarm || cl.Fingerprint.String() != strings.Repeat("2", 64) {
		t.Errorf("got %+v", cl)
	}
	if got := c.Nodes[2].Addresses[0]; got != netip.MustParseAddr("192.0.2.13") {
		t.Errorf("an IPv4 address in IPv6 form was not converted: %s", got)
	}
	if got := c.ControlAddress(c.Nodes[0]).String(); got != "192.0.2.11:4051" {
		t.Errorf("control address %s", got)
	}
	sum := sha256.Sum256([]byte(example(t)))
	if want := hex.EncodeToString(sum[:]); c.Hash() != want {
		t.Errorf("hash %s, want %s", c.Hash(), want)
	}
}

func TestLoadFails(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir); !os.IsNotExist(err) {
		t.Errorf("missing file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ClusterFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), ClusterFile) {
		t.Errorf("the error does not name the file: %v", err)
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	c, err := Parse([]byte(example(t)))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err != nil {
		t.Errorf("%v\n%s", err, data)
	}
}

func TestParseRefuses(t *testing.T) {
	for _, tt := range []struct {
		name, old, new string // one replacement in the example
		want           string // part of the error
	}{
		{"unknown field", `"keyID"`, `"extra": 1, "keyID"`, "unknown"},
		{"unknown field in a node", `"name": "node-1"`, `"name": "node-1", "nam": "x"`, "unknown"},
		{"field in other case", `"keyID"`, `"keyid"`, "keyid"},
		{"repeated field", `"keyID"`, `"keyID": "0123456789abcdef", "keyID"`, "duplicate"},
		{"no JSON", `"keyID":`, `"keyID"`, "keyID"},

		{"no key ID", `"keyID": "0123456789abcdef",`, "", "keyID is missing"},
		{"short key ID", "0123456789abcdef", "0123", "16 hexadecimal digits"},

		{"no server name", "keys.example.onion", "", "serverName"},
		{"final dot", "keys.example.onion", "keys.example.onion.", "serverName"},
		{"upper case", "keys.example.onion", "Keys.example.onion", "serverName"},
		{"address as server name", "keys.example.onion", "192.0.2.1", "serverName"},
		{"empty label", "keys.example.onion", "keys..onion", "serverName"},
		{"long server name", "keys.example.onion", strings.Repeat("abcdefg.", 32) + "onion", "serverName"},

		{"port missing", `"kms": 4050, `, "", "are required"},
		{"port too high", "4050", "65536", "ports"},
		{"same port twice", "4050", "4051", "must differ"},

		{"empty node name", `"node-1"`, `""`, `nodes[0]: name ""`},
		{"line break in a name", `"node-1"`, `"node\n1"`, "nodes[0]: name"},
		{"node name twice", `"node-2"`, `"node-1"`, "name node-1 is already used by nodes[0]"},
		{"client with the name of a node", `"operator"`, `"node-1"`, "name node-1 is already used by nodes[0]"},

		{"no UUID", "8f1c6d6e-0000-4000-8000-000000000001", "", "uuid"},
		{"zero UUID", "8f1c6d6e-0000-4000-8000-000000000001", "00000000-0000-0000-0000-000000000000", "does not identify"},
		{"all-F UUID", "8f1c6d6e-0000-4000-8000-000000000001", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "does not identify"},
		{"UUID twice in other case", "8f1c6d6e-0000-4000-8000-000000000001", "8f1c6d6e-0000-4000-8000-000000000002", "nodes[1]: uuid"},

		{"no address", `["192.0.2.12"]`, `[]`, "nodes[1]: addresses is empty"},
		{"empty address", `"192.0.2.12"`, `""`, "not the address of a machine"},
		{"address with prefix length", "192.0.2.12", "192.0.2.12/24", "addresses"},
		{"unspecified address", "192.0.2.12", "0.0.0.0", "not the address of a machine"},
		{"multicast address", "192.0.2.12", "ff02::1", "not the address of a machine"},
		{"address with zone", "192.0.2.12", "fe80::1%eth0", "not the address of a machine"},
		{"address twice", "192.0.2.12", "192.0.2.11", "address 192.0.2.11 is already used by nodes[0]"},
		{"address twice in other form", "192.0.2.12", "::ffff:192.0.2.11", "address 192.0.2.11 is already used by nodes[0]"},
		{"address twice in one node", "2001:db8::11", "192.0.2.11", "nodes[0]: address 192.0.2.11"},
		{"rescue address of a node", "192.0.2.50", "192.0.2.11", "rescueAddresses: address 192.0.2.11"},
		{"no rescue address", `["192.0.2.50"]`, `[]`, "rescueAddresses is empty"},

		{"unknown role", `"admin"`, `"root"`, `role "root"`},
		{"peer as role", `"admin"`, `"peer"`, `role "peer"`},
		{"no fingerprint", `, "sha256": "` + strings.Repeat("1", 64) + `"`, "", "sha256 is missing"},
		{"short fingerprint", strings.Repeat("1", 64), "11", "64 hexadecimal digits"},
		{"fingerprint twice", strings.Repeat("1", 64), strings.Repeat("2", 64), "clients[1]: sha256"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := strings.Replace(example(t), tt.old, tt.new, 1)
			if data == example(t) {
				t.Fatal("the test case does not change the example")
			}
			c, err := Parse([]byte(data))
			if err == nil || !strings.Contains(err.Error(), tt.want) || c != nil {
				t.Errorf("got error %v, want %q", err, tt.want)
			}
		})
	}
}

func TestParseRefusesDocuments(t *testing.T) {
	for name, data := range map[string]string{
		"nothing":        "",
		"null":           "null",
		"empty object":   "{}",
		"trailing data":  example(t) + "{}",
		"comment":        "// comment\n" + example(t),
		"nodes is empty": `{"nodes": []}`,
	} {
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestParseReportsAllProblems(t *testing.T) {
	_, err := Parse([]byte("{}"))
	if err == nil {
		t.Fatal("an empty configuration was accepted")
	}
	for _, want := range []string{"keyID", "serverName", "ports", "nodes", "rescueAddresses"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not mention %s", err, want)
		}
	}
}

func TestInventory(t *testing.T) {
	c, err := Load("testdata")
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{
		"192.0.2.11":        "node-1",
		"2001:db8::11":      "node-1",
		"::ffff:192.0.2.12": "node-2",
		"192.0.2.13":        "node-3",
		"192.0.2.50":        "",
		"2001:db8::12":      "",
	} {
		if n, ok := c.NodeByAddress(netip.MustParseAddr(addr)); n.Name != want || ok != (want != "") {
			t.Errorf("%s: got %q, %v", addr, n.Name, ok)
		}
	}
	if _, ok := c.NodeByAddress(netip.Addr{}); ok {
		t.Error("the zero address belongs to a node")
	}
	for id, want := range map[string]string{
		"8f1c6d6e-0000-4000-8000-000000000002": "node-2",
		"8F1C6D6E-0000-4000-8000-000000000003": "node-3",
		"8f1c6d6e-0000-4000-8000-000000000004": "",
	} {
		if n, ok := c.NodeByUUID(uuid.MustParse(id)); n.Name != want || ok != (want != "") {
			t.Errorf("%s: got %q, %v", id, n.Name, ok)
		}
	}
}

func TestSelf(t *testing.T) {
	c, err := Load("testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name  string
		local []netip.Addr
		want  string // empty if an error is expected
	}{
		{"one address", addrs("127.0.0.1", "192.0.2.12"), "node-2"},
		{"two addresses of one node", addrs("192.0.2.11", "2001:db8::11"), "node-1"},
		{"no address", nil, ""},
		{"only others", addrs("127.0.0.1", "192.0.2.50"), ""},
		{"two nodes", addrs("192.0.2.11", "192.0.2.12"), ""},
		{"two nodes and back", addrs("192.0.2.11", "192.0.2.12", "2001:db8::11"), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n, err := c.Self(tt.local)
			if n.Name != tt.want || (err == nil) != (tt.want != "") {
				t.Errorf("got %q, %v", n.Name, err)
			}
		})
	}
}

func TestLocalAddresses(t *testing.T) {
	got, err := LocalAddresses()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range got {
		if a.IsLoopback() {
			return
		}
	}
	t.Errorf("no loopback address in %v", got)
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(example(f)))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			return
		}
		// What was accepted keeps its meaning when it is written and read again.
		again, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		d, err := Parse(again)
		if err != nil {
			t.Fatalf("%v\n%s", err, again)
		}
		for _, n := range c.Nodes {
			for _, a := range n.Addresses {
				if got, ok := d.NodeByAddress(a); !ok || got.UUID != n.UUID {
					t.Fatalf("%s belongs to %v", a, got)
				}
			}
		}
	})
}
