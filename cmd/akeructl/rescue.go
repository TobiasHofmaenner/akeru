package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/control"
	"github.com/TobiasHofmaenner/akeru/internal/kmsserver"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

// openRescuePort opens the KMS port on the first rescue address that is assigned to this machine.
func openRescuePort(ctx context.Context, cfg *config.Config) (net.Listener, error) {
	var errs []error
	for _, a := range cfg.RescueAddresses {
		l, err := new(net.ListenConfig).Listen(ctx, "tcp", netip.AddrPortFrom(a, cfg.Ports.KMS).String())
		if err == nil {
			return l, nil
		}
		if errors.Is(err, syscall.EADDRNOTAVAIL) {
			err = fmt.Errorf("the rescue address %s is not assigned to this machine", a)
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func rescue(ctx context.Context, c *console, args []string) error {
	flags := newFlags("rescue --dir DIR\n\n" +
		"Answers the key requests of the nodes from this machine, with the master key from standard input, and delivers the\n" +
		"key to every instance that appears. Ends when all instances hold the key. This machine needs a rescue address.")
	dir := dirFlag(flags, "cluster.json, ca.crt, client.crt, client.key, rescue.crt and rescue.key")
	if err := c.parseWithDir(flags, args, dir); err != nil {
		return err
	}
	cl, err := openCluster(*dir)
	if _, ok := errors.AsType[*expiredError](err); ok {
		// The nodes do not need this certificate, and a new one needs no authority. A dead end here would be a total loss.
		return fmt.Errorf("%w. A new one is enough to answer the nodes: move %s and %s to another place, use "+
			"akeructl cert issue admin --name operator-2 --dir %s, and start again. "+
			"The instances accept it when it is in their cluster.json", err, config.ClientCert, config.ClientKey, *dir)
	}
	if err != nil {
		return err
	}
	store, err := openCertificate(*dir, config.RescueCert, config.RescueKey, cl.cfg.ServerName)
	if err != nil {
		return err
	}
	// Only a test. The port stays closed until there is a key, so that nodes try the next address.
	l, err := openRescuePort(ctx, cl.cfg)
	if err != nil {
		return err
	}
	address := l.Addr()
	_ = l.Close()

	r := &rescuer{cluster: cl, progress: progress{out: c.stdout, shown: make(map[string]string)}}
	if a, locked := r.learn(cl.status(ctx)); locked {
		return fmt.Errorf("%s is locked, %s. Find out why first, then use akeructl unlock", a.node.Name, decision(a.status))
	}
	key, err := c.readKey(ctx, cl.cfg.KeyID)
	if err != nil {
		return err
	}
	slot := masterkey.NewSlot(cl.cfg.KeyID, cl.cfg.UUIDs()...)
	if err := slot.Put(key); err != nil {
		return err
	}
	defer slot.Clear()
	r.slot = slot

	fmt.Fprintf(c.stdout, "Answering the nodes on %s. An interrupt ends the rescue.\n", address)
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var kmsErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		listen := func() (net.Listener, error) { return openRescuePort(context.Background(), cl.cfg) }
		kmsErr = kmsserver.Run(ctx, listen, pki.KMSServer(store), cl.cfg, slot, &r.progress)
		stop()
	})
	err = r.run(ctx)
	stop()
	wg.Wait() // the KMS port is closed before the key is overwritten
	if kmsErr != nil {
		return kmsErr
	}
	return err
}

// rescuer delivers the key to the instances while the KMS server answers the nodes.
type rescuer struct {
	*cluster
	slot     *masterkey.Slot
	progress progress

	// epoch is that of the last unlock that any instance has reported, 0 if none. A rescue is no decision of its own (5.1
	// no. 3): it continues the last unlock, and repeats its epoch. So every lock that came after that unlock wins over the
	// rescue, also if its instance becomes reachable only later. The clock of this machine has no influence.
	epoch int64
}

// learn takes over the last unlock from the answers. If one of them contains a lock that wins over it, it returns this one.
func (r *rescuer) learn(answers []answer) (by answer, locked bool) {
	for _, a := range answers {
		if p := a.status.Pair(); !p.Locked {
			r.epoch = max(r.epoch, p.Epoch) // 0 without an answer
		}
	}
	for _, a := range answers {
		if a.status.Pair().Wins(state.Pair{Epoch: r.epoch}) {
			return a, true
		}
	}
	return answer{}, false
}

// run works in rounds until every instance holds the key, an instance reports a newer lock, or ctx ends.
func (r *rescuer) run(ctx context.Context) error {
	holding := 0
	for {
		n, err := r.round(ctx)
		if err != nil {
			return err
		}
		if ctx.Err() == nil { // an interrupted round says nothing
			holding = n
		}
		if holding == len(r.cfg.Nodes) {
			return nil
		}
		select {
		case <-ctx.Done():
			return incompleteError(fmt.Sprintf("interrupted, %d of %d instances hold the key", holding, len(r.cfg.Nodes)))
		case <-time.After(roundInterval):
		}
	}
}

// round returns the number of instances that hold the key. It reads the status of all of them before it delivers the key
// to any, so that a lock is seen first.
func (r *rescuer) round(ctx context.Context) (holding int, err error) {
	answers := r.status(ctx)
	if err := r.stopIfLocked(answers); err != nil || ctx.Err() != nil {
		return 0, err
	}
	var empty []config.Node
	for _, a := range answers {
		switch {
		case notReached(a.err):
			r.progress.noInstance(a.node.Name)
		case a.err != nil:
			r.progress.show(a.node.Name, "instance: "+withoutPorts(a.err))
		case a.status.KeyID != r.cfg.KeyID:
			r.progress.show(a.node.Name, "problem: "+r.compare(a.status).Error())
		case a.status.State == state.Holding:
			holding++
			r.progress.show(a.node.Name, instanceHolds)
		case a.status.State == state.Locked:
			// Another instance reports an unlock that came later.
			r.progress.show(a.node.Name, "instance is locked and has not yet learned of the last unlock, "+decision(a.status))
		default:
			empty = append(empty, a.node)
		}
	}

	delivered := r.ask(empty, func(instance netip.AddrPort) (control.Status, error) {
		var status control.Status
		err := r.slot.Use(func(key masterkey.Key) error {
			var err error
			status, err = r.client.Unlock(ctx, instance, r.epoch, key)
			return err
		})
		return status, err
	})
	if err := r.stopIfLocked(delivered); err != nil || ctx.Err() != nil {
		return 0, err
	}
	for _, a := range delivered {
		if a.err != nil {
			r.progress.show(a.node.Name, "instance did not take the key: "+withoutPorts(a.err))
			continue
		}
		holding++
		r.progress.show(a.node.Name, instanceHolds)
	}
	return holding, nil
}

// stopIfLocked returns an error if an instance reports a lock that came after the last unlock.
func (r *rescuer) stopIfLocked(answers []answer) error {
	if a, locked := r.learn(answers); locked {
		return fmt.Errorf("stopped, because the key was withdrawn: %s reports %s", a.node.Name, decision(a.status))
	}
	return nil
}

// withoutPorts returns the text of an error without the addresses of a broken connection. The port of this side is another
// one in every round, and the same problem would be shown again and again.
func withoutPorts(err error) string {
	if op, ok := errors.AsType[*net.OpError](err); ok && op.Op != "remote error" {
		return op.Op + ": " + observe.Text(op.Err)
	}
	return observe.Text(err)
}

const (
	nodeWaiting   = "waiting"
	nodeSealed    = "sealed"
	nodeReleased  = "released"
	instanceHolds = "instance holds the key"
)

// progress prints a line whenever something changes for a node. It takes the events of the KMS server.
type progress struct {
	mu    sync.Mutex
	out   io.Writer
	shown map[string]string // the last text by node or address
}

func (p *progress) show(who, text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.print(who, text)
}

// print needs p.mu.
func (p *progress) print(who, text string) {
	if p.shown[who] != text {
		p.shown[who] = text
		fmt.Fprintf(p.out, "%s  %s: %s\n", time.Now().Format(time.TimeOnly), who, text)
	}
}

// noInstance keeps what is known about the last request of the node.
func (p *progress) noInstance(node string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if last := p.shown[node]; last == "" || last == instanceHolds {
		p.print(node, nodeWaiting)
	}
}

// Record implements observe.Recorder.
func (p *progress) Record(e observe.Event) {
	who := e.Node
	if who == "" {
		who = e.Source.String()
	}
	switch {
	case e.Operation == observe.OpSeal && e.Result == observe.ResultOK:
		p.show(who, nodeSealed)
	case e.Operation == observe.OpUnseal && e.Result == observe.ResultOK:
		p.show(who, nodeReleased)
	case e.Reason == observe.ReasonAddress:
		p.show(who, "connection refused, the address is not in cluster.json")
	case e.Reason == observe.ReasonLimit:
		p.show(who, "connection refused, too many connections")
	default:
		text := string(e.Operation) + " " + string(e.Result)
		if e.Err != nil {
			text += ": " + withoutPorts(e.Err)
		}
		p.show(who, text)
	}
}
