package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/control"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

// roundInterval is the pause between two rounds of a command that repeats.
const roundInterval = 5 * time.Second

// cluster gives access to all instances with the client certificate of a directory.
type cluster struct {
	cfg    *config.Config
	tls    *tls.Config
	client control.Client
}

func newCluster(cfg *config.Config, store *pki.Store) *cluster {
	tlsConfig := pki.ControlClient(store)
	return &cluster{cfg: cfg, tls: tlsConfig, client: control.NewClient(tlsConfig)}
}

func openCluster(dir string) (*cluster, error) {
	cfg, err := config.Load(dir)
	if err != nil {
		return nil, err
	}
	store, err := openCertificate(dir, config.ClientCert, config.ClientKey, cfg.ServerName)
	if err != nil {
		return nil, err
	}
	return newCluster(cfg, store), nil
}

// expiredError means that a certificate has expired, so that all others refuse it.
type expiredError struct {
	file string
	end  time.Time
}

func (e *expiredError) Error() string {
	return fmt.Sprintf("%s has expired on %s", e.file, date(e.end))
}

func openCertificate(dir, certFile, keyFile, serverName string) (*pki.Store, error) {
	store, err := pki.Open(dir, certFile, keyFile, serverName, time.Now)
	if err != nil {
		return nil, err
	}
	if end := store.Expiry()[certFile]; time.Now().After(end) {
		return nil, &expiredError{filepath.Join(dir, certFile), end}
	}
	return store, nil
}

// answer is what one instance answered to a call.
type answer struct {
	node   config.Node
	status control.Status // also set with some errors, see control.Client
	err    error
}

// ask calls the instances of the given nodes in parallel. The answers have the order of the nodes.
func (cl *cluster) ask(nodes []config.Node, call func(netip.AddrPort) (control.Status, error)) []answer {
	answers := make([]answer, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Go(func() {
			status, err := call(cl.cfg.ControlAddress(n))
			answers[i] = answer{n, status, explain(err)}
		})
	}
	wg.Wait()
	return answers
}

func (cl *cluster) status(ctx context.Context) []answer {
	return cl.ask(cl.cfg.Nodes, func(a netip.AddrPort) (control.Status, error) { return cl.client.Status(ctx, a) })
}

// explain adds the usual reason to an error that says only that the other side has ended the TLS connection.
func explain(err error) error {
	if isRemote(err) {
		return fmt.Errorf("%w (does the cluster.json of the instance contain this client certificate?)", err)
	}
	return err
}

// isRemote reports whether the other side has ended the TLS connection with an alert.
func isRemote(err error) bool {
	op, ok := errors.AsType[*net.OpError](err)
	return ok && op.Op == "remote error"
}

// notReached reports whether nothing answers at an address, which is normal while a node or its instance starts.
func notReached(err error) bool {
	if op, ok := errors.AsType[*net.OpError](err); ok && op.Op == "dial" {
		return true
	}
	timeout, ok := errors.AsType[net.Error](err)
	return ok && timeout.Timeout()
}

// newEpoch returns the epoch of an unlock (5.1 no. 2). It is chosen once per run, so that repetitions never win over a lock
// that was sent after the start.
func newEpoch(answers []answer) (int64, error) {
	epoch := time.Now().UnixMilli()
	for _, a := range answers {
		if a.status.Epoch == state.MaxEpoch {
			return 0, fmt.Errorf("%s knows a decision with the highest possible time, no unlock can follow. "+
				"Restart all instances, then unlock again", a.node.Name)
		}
		epoch = max(epoch, a.status.Epoch+1) // 0 without an answer
	}
	if epoch > state.MaxEpoch {
		return 0, fmt.Errorf("the clock of this machine is wrong, it shows the year %d", time.Now().Year())
	}
	return epoch, nil
}

func unlock(ctx context.Context, c *console, args []string) error {
	flags := newFlags("unlock --dir DIR [--wait DURATION]\n\n" +
		"Delivers the master key from standard input to all instances. This also removes a lock.")
	dir := dirFlag(flags, "cluster.json, ca.crt, client.crt and client.key")
	wait := waitFlag(flags)
	if err := c.parseRepeated(flags, args, dir, wait); err != nil {
		return err
	}
	cl, err := openCluster(*dir)
	if err != nil {
		return err
	}
	answers := cl.status(ctx)
	epoch, err := newEpoch(answers) // before the key is read: a lock that arrives in the meantime wins
	if err != nil {
		return err
	}
	key, err := c.readKey(ctx, cl.cfg.KeyID)
	if err != nil {
		return err
	}
	defer key.Wipe()
	return cl.repeat(ctx, c, *wait, state.Holding, cl.withReason(answers, func(a netip.AddrPort) (control.Status, error) {
		return cl.client.Unlock(ctx, a, epoch, key)
	}))
}

// withReason improves the error of a delivery. An instance ends the connection of a certificate that it does not accept
// while the key is still on its way, and all that the client may see is that the connection broke. The status call before
// it has sent less, and knows the reason.
func (cl *cluster) withReason(before []answer, call func(netip.AddrPort) (control.Status, error)) func(netip.AddrPort) (control.Status, error) {
	reasons := make(map[netip.AddrPort]error)
	for _, a := range before {
		if isRemote(a.err) {
			reasons[cl.cfg.ControlAddress(a.node)] = errors.Unwrap(a.err) // ask explains it again
		}
	}
	return func(a netip.AddrPort) (control.Status, error) {
		status, err := call(a)
		if reason := reasons[a]; reason != nil && status == (control.Status{}) && !notReached(err) && !isRemote(err) {
			err = reason
		}
		return status, err
	}
}

func lock(ctx context.Context, c *console, args []string) error {
	flags := newFlags("lock --dir DIR [--wait DURATION]\n\n" +
		"Withdraws the master key from all instances. An instance confirms when its key is overwritten.\n" +
		"Do not restart an instance before all have confirmed.")
	dir := dirFlag(flags, "cluster.json, ca.crt, client.crt and client.key")
	wait := waitFlag(flags)
	if err := c.parseRepeated(flags, args, dir, wait); err != nil {
		return err
	}
	cl, err := openCluster(*dir)
	if err != nil {
		return err
	}
	return cl.repeat(ctx, c, *wait, state.Locked, func(a netip.AddrPort) (control.Status, error) {
		return cl.client.Lock(ctx, a)
	})
}

// repeat calls all instances until all of them confirm the wanted state in the same round, or until wait has passed. There
// is always one round. An instance that has confirmed is asked again, because it can restart, or learn a newer decision.
func (cl *cluster) repeat(ctx context.Context, c *console, wait time.Duration, want state.State,
	call func(netip.AddrPort) (control.Status, error)) error {
	timeout := time.After(wait)
	shown := make(map[string]string)
	for {
		missing := 0
		var refused error
		for _, a := range cl.ask(cl.cfg.Nodes, call) {
			text := "confirmed, " + string(want)
			if a.err == nil && a.status.State != want {
				a.err = fmt.Errorf("the state is %s", a.status.State)
			}
			if a.err != nil {
				missing++
				text = "not confirmed: " + a.err.Error()
			}
			if shown[a.node.Name] != text {
				shown[a.node.Name] = text
				fmt.Fprintf(c.stdout, "%s: %s\n", a.node.Name, text)
			}
			if _, ok := errors.AsType[*control.PairError](a.err); ok {
				refused = fmt.Errorf("stopped, because %s knows a newer decision: %s", a.node.Name, decision(a.status))
			}
		}
		switch {
		case refused != nil:
			return refused
		case missing == 0:
			return nil
		}
		incomplete := incompleteError(fmt.Sprintf("%d of %d instances did not confirm", missing, len(cl.cfg.Nodes)))
		select {
		case <-ctx.Done():
			return incomplete
		case <-timeout:
			return incomplete
		case <-time.After(roundInterval):
		}
	}
}

func showStatus(ctx context.Context, c *console, args []string) error {
	flags := newFlags("status --dir DIR\n\nShows the state of every instance.")
	dir := dirFlag(flags, "cluster.json, ca.crt, client.crt and client.key")
	if err := c.parseWithDir(flags, args, dir); err != nil {
		return err
	}
	cl, err := openCluster(*dir)
	if err != nil {
		return err
	}

	answers := cl.status(ctx)
	holding := 0
	var notes []string
	table := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "NODE\tADDRESS\tSTATE\tLAST DECISION\tKEY ID\tVERSION\tCONFIGURATION")
	for _, a := range answers {
		address := a.node.Addresses[0]
		if a.err != nil {
			fmt.Fprintf(table, "%s\t%s\tunreachable\t-\t-\t-\t-\n", a.node.Name, address)
			notes = append(notes, fmt.Sprintf("%s: %v", a.node.Name, a.err))
			continue
		}
		s := a.status
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%.12s\n", a.node.Name, address, s.State, decision(s), s.KeyID, s.Version, s.ConfigHash)
		if err := cl.compare(s); err != nil {
			notes = append(notes, fmt.Sprintf("%s: %v", a.node.Name, err))
		}
		if s.State == state.Holding {
			holding++
		}
	}
	if err := table.Flush(); err != nil {
		return err
	}
	if len(notes) > 0 {
		fmt.Fprintf(c.stdout, "\n%s\n", strings.Join(notes, "\n"))
	}
	if missing := len(answers) - holding; missing > 0 {
		return incompleteError(fmt.Sprintf("%d of %d instances do not hold the key", missing, len(answers)))
	}
	return nil
}

// compare reports whether an instance uses another configuration than this directory.
func (cl *cluster) compare(s control.Status) error {
	switch {
	case s.KeyID != cl.cfg.KeyID:
		return fmt.Errorf("the instance expects the master key %s, the local cluster.json has %s", s.KeyID, cl.cfg.KeyID)
	case s.ConfigHash != cl.cfg.Hash():
		return fmt.Errorf("the instance uses another cluster.json, its hash is %.12s, the local one has %.12s", s.ConfigHash, cl.cfg.Hash())
	}
	return nil
}

// decision describes the pair of an instance.
func decision(s control.Status) string {
	if s.Epoch == 0 && !s.Locked {
		return "none"
	}
	verb := "unlock"
	if s.Locked {
		verb = "lock"
	}
	return verb + " " + time.UnixMilli(s.Epoch).UTC().Format("2006-01-02T15:04:05.000Z")
}

func date(t time.Time) string {
	return t.UTC().Format(time.DateOnly)
}
