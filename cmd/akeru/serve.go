package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/control"
	"github.com/TobiasHofmaenner/akeru/internal/kmsserver"
	"github.com/TobiasHofmaenner/akeru/internal/limit"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
	"github.com/TobiasHofmaenner/akeru/internal/replicate"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

const (
	reloadInterval = 30 * time.Second // the certificate files are read again
	flushInterval  = time.Minute      // the audit log tells how many lines were left out
)

// serve runs the instance of the node that has one of the local addresses, until ctx ends, which is not an error, or a
// part of it fails. dropped returns the number of lines that log has lost.
func serve(ctx context.Context, dir string, local []netip.Addr, log *slog.Logger, dropped func() uint64) error {
	cfg, err := config.Load(dir)
	if err != nil {
		return err
	}
	self, err := cfg.Self(local)
	if err != nil {
		return err
	}
	store, err := pki.Open(dir, config.PeerCert, config.PeerKey, cfg.ServerName, time.Now)
	if err != nil {
		return err
	}

	machine := state.New(cfg.KeyID, time.Now, cfg.UUIDs()...)
	var replicator *replicate.Replicator // needs the observer, which reads the peers only when it is asked
	observer := observe.New(log, time.Now, version, cfg.Hash(), observe.Sources{
		Snapshot: machine.Snapshot,
		Peers:    func() map[string]int { return replicator.Peers() },
		Expiry:   store.Expiry,
		Dropped:  dropped,
	})
	replicator = replicate.New(machine, cfg, self, control.NewClient(pki.ControlClient(store)), observer)
	authorizer := pki.NewAuthorizer(store, cfg.Clients)
	handler := control.NewHandler(machine, cfg, version, authorizer.Identify, observer)

	metricsListener, err := listen(self, cfg.Ports.Metrics)
	if err != nil {
		return fmt.Errorf("open the metrics port: %w", err)
	}
	defer metricsListener.Close()
	controlListener, err := listen(self, cfg.Ports.Control)
	if err != nil {
		return fmt.Errorf("open the control port: %w", err)
	}
	defer controlListener.Close()
	limited := func(l net.Listener, port string, exempt ...netip.Addr) net.Listener {
		return limit.New(l, func(source netip.Addr) {
			node, _ := cfg.NodeByAddress(source)
			observer.Record(observe.Event{
				Operation: observe.OpConnection, Result: observe.ResultRefused, Reason: observe.ReasonLimit,
				Node: node.Name, Source: source, Err: fmt.Errorf("on the %s port", port),
			})
		}, exempt...)
	}
	log.Info("the instance starts", "version", version, "node", self.Name, "address", self.Addresses[0],
		"keyID", cfg.KeyID, "config", cfg.Hash())

	// If one part fails, the others end too. A process that is only half alive would look healthy from some sides.
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	parts := []func() error{
		// The health checks of the node itself always get through. If they failed, the instance would be restarted and lose its
		// key.
		func() error { return observer.Serve(ctx, limited(metricsListener, "metrics", local...)) },
		func() error {
			return control.Serve(ctx, limited(controlListener, "control"), pki.ControlServer(store, authorizer), handler)
		},
		func() error {
			listenKMS := func() (net.Listener, error) { return listen(self, cfg.Ports.KMS) }
			return kmsserver.Run(ctx, listenKMS, pki.KMSServer(store), cfg, machine, observer)
		},
		func() error { replicator.Run(ctx); return nil },
		func() error { repeat(ctx, reloadInterval, func() { reload(store, log) }); return nil },
		func() error { repeat(ctx, flushInterval, observer.Flush); return nil },
		func() error { releaseMemory(ctx, machine); return nil },
	}
	ended := make(chan error, len(parts))
	for _, part := range parts {
		go func() { ended <- part() }()
	}
	var first error
	for range parts {
		if err := <-ended; first == nil {
			first = err
		}
		stop()
	}
	// Nobody uses the key any more. The kernel clears the memory of a process only when another one gets it.
	machine.Forget()
	observer.Flush()
	return first
}

// listen opens a port on the address that all others use for the instance of n.
func listen(n config.Node, port uint16) (net.Listener, error) {
	return new(net.ListenConfig).Listen(context.Background(), "tcp", netip.AddrPortFrom(n.Addresses[0], port).String())
}

func repeat(ctx context.Context, every time.Duration, f func()) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f()
		}
	}
}

// reload reads the certificate files again, so that a renewed certificate is used without a restart. Files that are not
// usable are reported every time, because the previous ones stay in use only until they expire.
func reload(store *pki.Store, log *slog.Logger) {
	if err := store.Reload(); err != nil {
		log.Error("the certificate files are not usable, the previous ones stay in use", "error", err)
	}
}
