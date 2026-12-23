package main

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
)

func generateKey(_ context.Context, c *console, args []string) error {
	flags := newFlags("key generate\n\nPrints a new master key to standard output and its key ID to standard error.")
	if err := c.parse(flags, args); err != nil {
		return err
	}
	c.protectMemory()
	key := masterkey.Generate()
	defer key.Wipe()
	text := key.Text()
	defer masterkey.Wipe(text)
	if _, err := c.stdout.Write(text); err != nil {
		return fmt.Errorf("print the master key: %w", err)
	}
	if _, err := fmt.Fprintln(c.stdout); err != nil {
		return fmt.Errorf("print the master key: %w", err)
	}
	fmt.Fprintf(c.stderr, "key ID: %s\n", key.ID())
	return nil
}

func initialize(_ context.Context, c *console, args []string) error {
	flags := newFlags("init --dir DIR --key-id ID --server-name NAME\n\n" +
		"Creates the certificate authority, the peer, rescue and admin certificates and a skeleton of cluster.json.")
	dir := flags.String("dir", "", "`directory` for the new files (required)")
	serverName := flags.String("server-name", "", "`name` of the service, for example keys.example.onion (required, see docs/talos.md)")
	var keyID masterkey.ID
	flags.TextVar(&keyID, "key-id", masterkey.ID{}, "`ID` that key generate has shown (required)")
	if err := c.parseWithDir(flags, args, dir); err != nil {
		return err
	}
	if keyID == (masterkey.ID{}) {
		return usageError("--key-id is required")
	}
	if err := config.CheckServerName(*serverName); err != nil {
		return usageError("--server-name: " + err.Error())
	}

	c.protectMemory()
	now := time.Now()
	caCert, caKey, err := pki.NewCA(*serverName, now)
	if err != nil {
		return err
	}
	peerCert, peerKey, err := pki.Issue(caCert, caKey, pki.KindPeer, *serverName, now)
	if err != nil {
		return err
	}
	rescueCert, rescueKey, err := pki.Issue(caCert, caKey, pki.KindRescue, *serverName, now)
	if err != nil {
		return err
	}
	clientCert, clientKey, fingerprint, err := pki.NewClient("operator", now)
	if err != nil {
		return err
	}
	// The empty values are not valid, so that no command accepts the file before the operator has completed it.
	cluster, err := json.Marshal(config.Config{
		KeyID:      keyID,
		ServerName: *serverName,
		Ports:      config.Ports{KMS: 4050, Control: 4051, Metrics: 4052},
		Nodes:      []config.Node{{}},
		Clients:    []config.Client{{Name: "operator", Role: config.RoleAdmin, Fingerprint: fingerprint}},
	}, jsontext.WithIndent("  "))
	if err != nil {
		return err
	}

	err = createFiles(*dir,
		file{config.CACert, caCert, publicFile}, file{config.CAKey, caKey, privateFile},
		file{config.PeerCert, peerCert, publicFile}, file{config.PeerKey, peerKey, privateFile},
		file{config.RescueCert, rescueCert, publicFile}, file{config.RescueKey, rescueKey, privateFile},
		file{config.ClientCert, clientCert, publicFile}, file{config.ClientKey, clientKey, privateFile},
		file{config.ClusterFile, append(cluster, '\n'), publicFile},
	)
	if err != nil {
		return err
	}
	if warning := nameWarning(*serverName); warning != "" {
		fmt.Fprintf(c.stderr, "warning: %s\n", warning)
	}
	fmt.Fprintf(c.stderr, "Created the certificates and %s.\n"+
		"Next: enter the nodes and the rescue addresses in this file. Keep %s offline, it is worth as much as the master key.\n",
		filepath.Join(*dir, config.ClusterFile), filepath.Join(*dir, config.CAKey))
	return nil
}

// nameWarning returns what is wrong with a server name that is valid, but probably not what the operator wants (8.6).
func nameWarning(serverName string) string {
	if strings.HasSuffix(serverName, ".onion") {
		return ""
	}
	return fmt.Sprintf("the server name %s does not end in .onion. Nodes ask their DNS servers for it before they open a volume, "+
		"and wait if there is no answer. See docs/talos.md", serverName)
}

func issueCertificate(_ context.Context, c *console, args []string) error {
	flags := newFlags("cert issue peer|rescue --dir DIR\n       akeructl cert issue admin|alarm --name NAME --dir DIR\n\n" +
		"peer and rescue need ca.crt, ca.key and cluster.json in DIR and create tls.crt or rescue.crt with its key.\n" +
		"admin and alarm create client.crt with its key, and print the entry for the list clients in cluster.json.")
	dir := flags.String("dir", "", "`directory` for the new files (required)")
	name := flags.String("name", "", "`name` of the client, only for admin and alarm")
	kind := ""
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		kind, args = args[0], args[1:]
	}
	if err := c.parseWithDir(flags, args, dir); err != nil {
		return err
	}

	switch kind {
	case string(pki.KindPeer), string(pki.KindRescue):
		if *name != "" {
			return usageError("--name is only for admin and alarm")
		}
		c.protectMemory()
		if kind == string(pki.KindPeer) {
			return c.issueServer(*dir, pki.KindPeer, config.PeerCert, config.PeerKey)
		}
		return c.issueServer(*dir, pki.KindRescue, config.RescueCert, config.RescueKey)
	case string(config.RoleAdmin), string(config.RoleAlarm):
		if *name == "" {
			return usageError("--name is required for admin and alarm")
		}
		c.protectMemory()
		return c.issueClient(*dir, config.Role(kind), *name)
	case "":
		return usageError("the kind of the certificate is missing: peer, rescue, admin or alarm")
	}
	return usageError(fmt.Sprintf("unknown kind %q, known are peer, rescue, admin and alarm", kind))
}

func (c *console) issueServer(dir string, kind pki.Kind, certFile, keyFile string) error {
	cfg, err := config.Load(dir)
	if err != nil {
		return err
	}
	caCert, err := os.ReadFile(filepath.Join(dir, config.CACert))
	if err != nil {
		return err
	}
	caKey, err := os.ReadFile(filepath.Join(dir, config.CAKey))
	if err != nil {
		return err
	}
	cert, key, err := pki.Issue(caCert, caKey, kind, cfg.ServerName, time.Now())
	if err != nil {
		return err
	}
	if err := createFiles(dir, file{certFile, cert, publicFile}, file{keyFile, key, privateFile}); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Created %s and %s.\n", filepath.Join(dir, certFile), filepath.Join(dir, keyFile))
	return nil
}

func (c *console) issueClient(dir string, role config.Role, name string) error {
	cert, key, fingerprint, err := pki.NewClient(name, time.Now())
	if err != nil {
		return err
	}
	entry, err := json.Marshal(config.Client{Name: name, Role: role, Fingerprint: fingerprint})
	if err != nil {
		return err
	}
	err = createFiles(dir, file{config.ClientCert, cert, publicFile}, file{config.ClientKey, key, privateFile})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Created %s and %s. Entry for clients in %s:\n",
		filepath.Join(dir, config.ClientCert), filepath.Join(dir, config.ClientKey), config.ClusterFile)
	_, err = fmt.Fprintf(c.stdout, "%s\n", entry)
	return err
}

const (
	publicFile  os.FileMode = 0o644
	privateFile os.FileMode = 0o600
)

type file struct {
	name string
	data []byte
	mode os.FileMode
}

// createFiles creates all files in dir or none. It never overwrites a file.
func createFiles(dir string, files ...file) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for i, f := range files {
		if err := createFile(filepath.Join(dir, f.name), f); err != nil {
			for _, created := range files[:i] {
				_ = os.Remove(filepath.Join(dir, created.name))
			}
			return err
		}
	}
	return nil
}

func createFile(path string, f file) error {
	h, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.mode)
	if err != nil {
		return err
	}
	_, err = h.Write(f.data)
	if err == nil {
		err = h.Sync() // the key of the authority exists nowhere else
	}
	if closeErr := h.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
