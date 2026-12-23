package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
)

// renewBefore is how long before its end a certificate counts as close to expiry. The alert rule uses the same time.
const renewBefore = 30 * 24 * time.Hour

const dialTimeout = 2 * time.Second

// report prints one line per check and counts the failed ones.
type report struct {
	out    io.Writer
	failed int
}

func (r *report) line(problem error, format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	if problem != nil {
		r.failed++
		fmt.Fprintf(r.out, "FAIL  %s: %v\n", text, problem)
		return
	}
	fmt.Fprintf(r.out, "ok    %s\n", text)
}

func check(ctx context.Context, c *console, args []string) error {
	flags := newFlags("check --dir DIR [--key]\n\n" +
		"Checks whether a rescue from this machine would work now: certificates, rescue address and instances.")
	dir := dirFlag(flags, "cluster.json, ca.crt, client.crt, client.key, rescue.crt and rescue.key")
	withKey := flags.Bool("key", false, "also read a master key from standard input and compare its key ID")
	if err := c.parseWithDir(flags, args, dir); err != nil {
		return err
	}
	cfg, err := config.Load(*dir)
	if err != nil {
		return err
	}

	r := &report{out: c.stdout}
	r.line(nil, "%s is valid, its hash is %.12s", config.ClusterFile, cfg.Hash())
	if warning := nameWarning(cfg.ServerName); warning != "" {
		fmt.Fprintf(c.stdout, "note  %s\n", warning) // not a failure, because it is possible under the conditions of 8.6
	}
	if *withKey {
		key, err := c.readKey(ctx, cfg.KeyID)
		key.Wipe()
		r.line(err, "the master key has the key ID %s", cfg.KeyID)
	}

	client, err := pki.Open(*dir, config.ClientCert, config.ClientKey, cfg.ServerName, time.Now)
	r.line(err, "the client certificate is usable")
	rescueCert, err := pki.Open(*dir, config.RescueCert, config.RescueKey, cfg.ServerName, time.Now)
	r.line(err, "the rescue certificate is usable")
	expiry := make(map[string]time.Time)
	for _, s := range []*pki.Store{client, rescueCert} {
		if s != nil {
			maps.Copy(expiry, s.Expiry())
		}
	}
	for _, name := range slices.Sorted(maps.Keys(expiry)) {
		r.line(checkExpiry(expiry[name]), "%s is valid until %s", name, date(expiry[name]))
	}

	l, err := openRescuePort(ctx, cfg)
	if err == nil {
		r.line(nil, "this machine has a rescue address and its KMS port is free: %s", l.Addr())
		_ = l.Close()
	} else {
		r.line(err, "this machine has a rescue address and its KMS port is free")
	}

	if client != nil {
		cl := newCluster(cfg, client)
		for _, a := range cl.status(ctx) {
			cl.checkInstance(ctx, r, a)
		}
	}
	if r.failed > 0 {
		return fmt.Errorf("%d checks failed", r.failed)
	}
	return nil
}

func checkExpiry(end time.Time) error {
	switch left := time.Until(end); {
	case left < 0:
		return errors.New("it has expired")
	case left < renewBefore:
		return fmt.Errorf("it expires in less than %d days", int(renewBefore.Hours()/24))
	}
	return nil
}

func (cl *cluster) checkInstance(ctx context.Context, r *report, a answer) {
	address := cl.cfg.ControlAddress(a.node)
	if a.err != nil {
		r.line(a.err, "%s answers on %s", a.node.Name, address)
		return
	}
	s := a.status
	r.line(cl.compare(s), "%s answers on %s: %s, last decision: %s, version %s", a.node.Name, address, s.State, decision(s), s.Version)
	end, err := cl.certificateEnd(ctx, address)
	if err != nil {
		r.line(err, "%s has a valid certificate", a.node.Name)
		return
	}
	r.line(checkExpiry(end), "%s uses a certificate that is valid until %s", a.node.Name, date(end))
}

// certificateEnd returns the end of validity of the certificate that an instance uses now.
func (cl *cluster) certificateEnd(ctx context.Context, instance netip.AddrPort) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	dialer := tls.Dialer{Config: cl.tls}
	conn, err := dialer.DialContext(ctx, "tcp", instance.String())
	if err != nil {
		return time.Time{}, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState().PeerCertificates[0].NotAfter, nil
}
