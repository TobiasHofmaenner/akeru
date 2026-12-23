package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
)

// The complete example in docs/talos.md is this output.
var talosDocuments = template.Must(template.New("").Parse(
	`# Not in this output: STATE needs a VolumeConfig of its own, with a TPM key. Without it, whoever has a node can read the
# contents of STATE, and so everything that protects the other volumes. docs/talos.md contains an example.

# The encrypted volume. The other system volumes, except STATE, take the same section "encryption", and so do
# UserVolumeConfig and RawVolumeConfig.
apiVersion: v1alpha1
kind: VolumeConfig
name: EPHEMERAL
encryption:
  provider: luks2
  keys:
    - slot: 0
      kms:
        # With https:// and with a dot at the end of the name, see docs/talos.md.
        endpoint: https://{{.ServerName}}.:{{.Port}}
      lockToState: true
---
# The addresses of the service: every instance and every rescue address, one document per address.
{{range .Addresses -}}
apiVersion: v1alpha1
kind: StaticHostConfig
name: {{.}}
hostnames:
  - {{$.ServerName}}
---
{{end -}}
# The content of ca.crt.
apiVersion: v1alpha1
kind: TrustedRootsConfig
name: akeru
certificates: |-
  {{.Authorities}}
`))

func printTalosConfig(_ context.Context, c *console, args []string) error {
	flags := newFlags("talos config --dir DIR\n\n" +
		"Prints the documents for the machine configuration of all nodes. docs/talos.md explains them and what is missing.")
	dir := dirFlag(flags, "cluster.json and ca.crt")
	if err := c.parseWithDir(flags, args, dir); err != nil {
		return err
	}
	cfg, err := config.Load(*dir)
	if err != nil {
		return err
	}
	name := filepath.Join(*dir, config.CACert)
	authorities, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if err := pki.CheckAuthorities(authorities); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}

	var addresses []string
	for _, n := range cfg.Nodes {
		addresses = append(addresses, yamlAddress(n.Addresses[0]))
	}
	for _, a := range cfg.RescueAddresses {
		addresses = append(addresses, yamlAddress(a))
	}
	return talosDocuments.Execute(c.stdout, map[string]any{
		"ServerName":  cfg.ServerName,
		"Port":        cfg.Ports.KMS,
		"Addresses":   addresses,
		"Authorities": strings.ReplaceAll(strings.TrimSpace(string(authorities)), "\n", "\n  "),
	})
}

// yamlAddress quotes IPv6 addresses, because a colon at the end has a meaning in YAML.
func yamlAddress(a netip.Addr) string {
	if a.Is4() {
		return a.String()
	}
	return `"` + a.String() + `"`
}
