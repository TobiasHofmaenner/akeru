// Package replicate polls the peers of an instance, adopts the winning pair and copies the master key.
package replicate

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"sync"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/control"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

// Unreachable counts the peers without an answer in the result of Peers, next to the states.
const Unreachable = "unreachable"

const pollInterval = 5 * time.Second

// Replicator keeps one instance in line with its peers.
type Replicator struct {
	machine *state.Machine
	client  control.Client
	rec     observe.Recorder
	peers   []peer

	mu     sync.Mutex
	counts map[string]int // never changed, only replaced
}

type peer struct {
	name    string
	address netip.AddrPort
}

// answer is what a peer reported in one round.
type answer struct {
	peer   peer
	status control.Status
	err    error
}

// New returns a replicator for the instance of node self. Its peers are all other nodes in cfg.
func New(m *state.Machine, cfg *config.Config, self config.Node, client control.Client, rec observe.Recorder) *Replicator {
	r := &Replicator{machine: m, client: client, rec: rec}
	for _, n := range cfg.Nodes {
		if n.Name != self.Name {
			r.peers = append(r.peers, peer{n.Name, cfg.ControlAddress(n)})
		}
	}
	r.counts = count(nil)
	r.counts[Unreachable] = len(r.peers)
	return r
}

// Run polls immediately and then every 5 seconds until ctx ends.
func (r *Replicator) Run(ctx context.Context) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		r.Poll(ctx)
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

// Poll does one round: it asks all peers in parallel, adopts the winning pair, and copies the key if the rules permit it.
// A peer without an answer does not prevent this.
func (r *Replicator) Poll(ctx context.Context) {
	answers := r.ask(ctx)
	if ctx.Err() != nil {
		return // the missing answers say nothing about the peers
	}
	counts := count(answers)
	r.mu.Lock()
	r.counts = counts
	r.mu.Unlock()

	now := r.adopt(answers)
	if now.State == state.Empty {
		r.copyKey(ctx, now.Pair, answers)
	}
}

// Peers returns the number of peers by state in the last round. All states and Unreachable are always present.
func (r *Replicator) Peers() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.counts)
}

func (r *Replicator) ask(ctx context.Context) []answer {
	answers := make([]answer, len(r.peers))
	var wg sync.WaitGroup
	for i, p := range r.peers {
		wg.Go(func() {
			status, err := r.client.Status(ctx, p.address)
			answers[i] = answer{p, status, err}
		})
	}
	wg.Wait()
	return answers
}

func count(answers []answer) map[string]int {
	counts := map[string]int{string(state.Empty): 0, string(state.Holding): 0, string(state.Locked): 0, Unreachable: 0}
	for _, a := range answers {
		if a.err != nil {
			counts[Unreachable]++
		} else {
			counts[string(a.status.State)]++
		}
	}
	return counts
}

// adopt hands the winner of the whole round to the machine. Going through the answers one by one could drop the key
// because of an old lock, although another answer contains the unlock that came after it.
func (r *Replicator) adopt(answers []answer) state.Snapshot {
	before := r.machine.Snapshot()
	winner := before.Pair
	var from peer
	for _, a := range answers {
		if a.err == nil && a.status.Pair().Wins(winner) {
			winner, from = a.status.Pair(), a.peer
		}
	}
	after := r.machine.Adopt(winner)
	if winner != before.Pair && winner.Locked && after.Pair == winner {
		r.record(observe.OpLock, observe.ResultOK, from, nil)
	}
	return after
}

// copyKey asks the holders with the given pair one after the other until one of them delivers the key.
func (r *Replicator) copyKey(ctx context.Context, pair state.Pair, answers []answer) {
	for _, a := range answers {
		if a.err != nil || a.status.State != state.Holding || a.status.Pair() != pair {
			continue
		}
		key, epoch, err := r.client.Key(ctx, a.peer.address)
		if err != nil {
			r.record(observe.OpKeyReceived, observe.ResultFailed, a.peer, err)
			continue
		}
		// The epoch of the answer and not the one of the poll: the peer may have learned a newer decision since then.
		_, err = r.machine.Copied(state.Pair{Epoch: epoch}, key)
		if errors.Is(err, state.ErrPair) {
			// A decision has overtaken the key, for example a lock. That is no reason for an alert, unlike a wrong key.
			r.record(observe.OpKeyReceived, observe.ResultFailed, a.peer, err)
			continue
		}
		if err != nil {
			r.record(observe.OpKeyReceived, observe.ResultRefused, a.peer, err)
			continue
		}
		r.record(observe.OpKeyReceived, observe.ResultOK, a.peer, nil)
		return
	}
}

func (r *Replicator) record(op observe.Operation, result observe.Result, p peer, err error) {
	r.rec.Record(observe.Event{Operation: op, Result: result, Node: p.name, Source: p.address.Addr(), Err: err})
}
