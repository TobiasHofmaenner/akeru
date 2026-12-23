package replicate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/control"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func testKey() masterkey.Key {
	return must(masterkey.New(bytes.Repeat([]byte("k"), masterkey.Size)))
}

func otherKey() masterkey.Key {
	return must(masterkey.New(bytes.Repeat([]byte("x"), masterkey.Size)))
}

func clock() time.Time { return time.UnixMilli(1000) }

func testConfig() *config.Config {
	return must(config.Parse(fmt.Appendf(nil, `{
		"keyID": %q, "serverName": "keys.example.onion", "ports": {"kms": 4050, "control": 4051, "metrics": 4052},
		"nodes": [
			{"name": "self", "uuid": "8f1c6d6e-0000-4000-8000-000000000001", "addresses": ["192.0.2.11"]},
			{"name": "a", "uuid": "8f1c6d6e-0000-4000-8000-000000000002", "addresses": ["192.0.2.12", "2001:db8::12"]},
			{"name": "b", "uuid": "8f1c6d6e-0000-4000-8000-000000000003", "addresses": ["192.0.2.13"]},
			{"name": "c", "uuid": "8f1c6d6e-0000-4000-8000-000000000004", "addresses": ["192.0.2.14"]}
		],
		"rescueAddresses": ["192.0.2.50"], "clients": []
	}`, testKey().ID())))
}

var addresses = map[string]netip.AddrPort{
	"a": netip.MustParseAddrPort("192.0.2.12:4051"),
	"b": netip.MustParseAddrPort("192.0.2.13:4051"),
	"c": netip.MustParseAddrPort("192.0.2.14:4051"),
}

// fakePeer is the other side of a fake client. The zero value holds nothing and knows no decision.
type fakePeer struct {
	state state.State
	pair  state.Pair

	key      func() masterkey.Key // testKey if nil
	keyEpoch int64                // of the answer with the key, that of pair if 0
	keyErr   error
	onKey    func() // runs while the key is on its way
}

type network struct {
	mu    sync.Mutex
	peers map[string]fakePeer // a peer that is missing here does not answer
	calls []string
}

func (n *network) find(call string, address netip.AddrPort) (fakePeer, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for name, a := range addresses {
		if a == address {
			n.calls = append(n.calls, call+" "+name)
			if p, ok := n.peers[name]; ok {
				return p, nil
			}
			return fakePeer{}, errors.New("no answer")
		}
	}
	return fakePeer{}, fmt.Errorf("%s is not the first address of a peer", address)
}

func (n *network) Status(_ context.Context, address netip.AddrPort) (control.Status, error) {
	p, err := n.find("status", address)
	if err != nil {
		return control.Status{}, err
	}
	s := p.state
	if s == "" {
		s = state.Empty
	}
	return control.Status{State: s, Epoch: p.pair.Epoch, Locked: p.pair.Locked}, nil
}

func (n *network) Key(_ context.Context, address netip.AddrPort) (masterkey.Key, int64, error) {
	p, err := n.find("key", address)
	if err != nil {
		return masterkey.Key{}, 0, err
	}
	if p.onKey != nil {
		p.onKey()
	}
	if p.keyErr != nil {
		return masterkey.Key{}, 0, p.keyErr
	}
	epoch := p.pair.Epoch
	if p.keyEpoch != 0 {
		epoch = p.keyEpoch
	}
	if p.key != nil {
		return p.key(), epoch, nil
	}
	return testKey(), epoch, nil
}

func (n *network) Unlock(context.Context, netip.AddrPort, int64, masterkey.Key) (control.Status, error) {
	panic("a replicator never unlocks")
}

func (n *network) Lock(context.Context, netip.AddrPort) (control.Status, error) {
	panic("a replicator never locks")
}

// events is a Recorder.
type events struct {
	mu   sync.Mutex
	list []observe.Event
}

func (e *events) Record(event observe.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, event)
}

func (e *events) String() string {
	var lines []string
	for _, ev := range e.list {
		lines = append(lines, fmt.Sprintf("%s %s %s %s", ev.Operation, ev.Result, ev.Node, ev.Source))
	}
	return strings.Join(lines, ", ")
}

func holding(epoch int64) fakePeer {
	return fakePeer{state: state.Holding, pair: state.Pair{Epoch: epoch}}
}

func locked(epoch int64) fakePeer {
	return fakePeer{state: state.Locked, pair: state.Pair{Epoch: epoch, Locked: true}}
}

func TestPoll(t *testing.T) {
	unlocked := func(epoch int64) func(*state.Machine) {
		return func(m *state.Machine) { must(m.Unlock(epoch, testKey())) }
	}
	lockedSelf := func(m *state.Machine) { m.Lock() } // epoch 1000
	pair := func(epoch int64, locked bool) state.Pair { return state.Pair{Epoch: epoch, Locked: locked} }

	tests := []struct {
		name   string
		self   func(*state.Machine)
		peers  map[string]fakePeer
		want   state.Snapshot
		events string
		asked  []string // for the key
	}{
		{
			name: "all peers unreachable",
			want: state.Snapshot{State: state.Empty},
		},
		{
			name:   "copies from a holder although a peer is unreachable",
			peers:  map[string]fakePeer{"a": {}, "b": holding(5)},
			want:   state.Snapshot{State: state.Holding, Pair: pair(5, false)},
			events: "key-received ok b 192.0.2.13",
			asked:  []string{"key b"},
		},
		{
			name:   "asks only until one delivers",
			peers:  map[string]fakePeer{"a": holding(5), "b": holding(5), "c": holding(5)},
			want:   state.Snapshot{State: state.Holding, Pair: pair(5, false)},
			events: "key-received ok a 192.0.2.12",
			asked:  []string{"key a"},
		},
		{
			name: "next holder after an error",
			peers: map[string]fakePeer{
				"a": {state: state.Holding, pair: pair(5, false), keyErr: control.ErrNotHolding},
				"b": holding(5),
			},
			want:   state.Snapshot{State: state.Holding, Pair: pair(5, false)},
			events: "key-received failed a 192.0.2.12, key-received ok b 192.0.2.13",
			asked:  []string{"key a", "key b"},
		},
		{
			name: "next holder after a wrong key",
			peers: map[string]fakePeer{
				"a": {state: state.Holding, pair: pair(5, false), key: otherKey},
				"b": holding(5),
			},
			want:   state.Snapshot{State: state.Holding, Pair: pair(5, false)},
			events: "key-received refused a 192.0.2.12, key-received ok b 192.0.2.13",
			asked:  []string{"key a", "key b"},
		},
		{
			name:   "never copies from a holder that missed the lock",
			peers:  map[string]fakePeer{"a": holding(5), "b": locked(6)},
			want:   state.Snapshot{State: state.Locked, Pair: pair(6, true)},
			events: "lock ok b 192.0.2.13",
		},
		{
			name:   "at equal epochs the lock wins",
			peers:  map[string]fakePeer{"a": holding(5), "b": locked(5)},
			want:   state.Snapshot{State: state.Locked, Pair: pair(5, true)},
			events: "lock ok b 192.0.2.13",
		},
		{
			name:  "copies only from a holder with the winning pair",
			peers: map[string]fakePeer{"a": holding(5), "b": {pair: pair(6, false)}},
			want:  state.Snapshot{State: state.Empty, Pair: pair(6, false)},
		},
		{
			name:   "a holder drops the key because of a newer lock",
			self:   unlocked(5),
			peers:  map[string]fakePeer{"a": holding(5), "c": locked(6)},
			want:   state.Snapshot{State: state.Locked, Pair: pair(6, true)},
			events: "lock ok c 192.0.2.14",
		},
		{
			name:  "a holder ignores an older lock",
			self:  unlocked(5),
			peers: map[string]fakePeer{"a": locked(4)},
			want:  state.Snapshot{State: state.Holding, Pair: pair(5, false)},
		},
		{
			name:  "a holder adopts a newer unlock and does not ask for the key",
			self:  unlocked(5),
			peers: map[string]fakePeer{"a": holding(6)},
			want:  state.Snapshot{State: state.Holding, Pair: pair(6, false)},
		},
		{
			name:  "a locked instance stays locked",
			self:  lockedSelf,
			peers: map[string]fakePeer{"a": holding(5), "b": locked(1000)},
			want:  state.Snapshot{State: state.Locked, Pair: pair(1000, true)},
		},
		{
			name:   "a locked instance learns of the unlock and copies the key",
			self:   lockedSelf,
			peers:  map[string]fakePeer{"a": holding(1001)},
			want:   state.Snapshot{State: state.Holding, Pair: pair(1001, false)},
			events: "key-received ok a 192.0.2.12",
			asked:  []string{"key a"},
		},
		{
			name: "a key with another epoch than in the poll is not used",
			peers: map[string]fakePeer{
				"a": {state: state.Holding, pair: pair(5, false), keyEpoch: 6},
			},
			want:   state.Snapshot{State: state.Empty, Pair: pair(5, false)},
			events: "key-received failed a 192.0.2.12",
			asked:  []string{"key a"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, n, e := testConfig(), &network{peers: tt.peers}, new(events)
			m := state.New(cfg.KeyID, clock)
			if tt.self != nil {
				tt.self(m)
			}
			r := New(m, cfg, cfg.Nodes[0], n, e)
			r.Poll(t.Context())
			if got := m.Snapshot(); got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
			if got := e.String(); got != tt.events {
				t.Errorf("events %q, want %q", got, tt.events)
			}
			asked := slices.DeleteFunc(slices.Clone(n.calls), func(c string) bool { return strings.HasPrefix(c, "status") })
			if !slices.Equal(asked, tt.asked) {
				t.Errorf("asked for %q, want %q", asked, tt.asked)
			}
			for _, ev := range e.list {
				if (ev.Err == nil) != (ev.Result == observe.ResultOK) {
					t.Errorf("event %+v: the error does not match the result", ev)
				}
			}
		})
	}
}

// In one round, one peer reports an old lock and another one the unlock that came after it. The key must not be dropped,
// not even for a moment, whatever the order of the answers is.
func TestPollKeepsKeyWithoutInterruption(t *testing.T) {
	for _, peers := range []map[string]fakePeer{
		{"a": locked(6), "b": holding(7)},
		{"a": holding(7), "b": locked(6)},
	} {
		cfg := testConfig()
		m := state.New(cfg.KeyID, clock)
		must(m.Unlock(5, testKey()))
		_, changed := m.Held()
		New(m, cfg, cfg.Nodes[0], &network{peers: peers}, new(events)).Poll(t.Context())
		select {
		case <-changed:
			t.Error("the key was dropped")
		default:
		}
		if want := (state.Snapshot{State: state.Holding, Pair: state.Pair{Epoch: 7}}); m.Snapshot() != want {
			t.Errorf("got %+v, want %+v", m.Snapshot(), want)
		}
	}
}

func TestLockWhileKeyIsOnItsWay(t *testing.T) {
	cfg, e := testConfig(), new(events)
	m := state.New(cfg.KeyID, clock)
	peer := holding(5)
	peer.onKey = func() { m.Lock() }
	New(m, cfg, cfg.Nodes[0], &network{peers: map[string]fakePeer{"a": peer}}, e).Poll(t.Context())
	if got := m.Snapshot().State; got != state.Locked {
		t.Errorf("state %s, want Locked", got)
	}
	// Not refused, which would raise an alert although nothing is wrong.
	if want := "key-received failed a 192.0.2.12"; e.String() != want {
		t.Errorf("events %q, want %q", e, want)
	}
}

func TestPeers(t *testing.T) {
	cfg := testConfig()
	n := &network{peers: map[string]fakePeer{"a": holding(5), "b": locked(6)}}
	r := New(state.New(cfg.KeyID, clock), cfg, cfg.Nodes[0], n, new(events))

	want := map[string]int{"Empty": 0, "Holding": 0, "Locked": 0, Unreachable: 3}
	if got := r.Peers(); !maps.Equal(got, want) {
		t.Errorf("before the first round: got %v, want %v", got, want)
	}
	r.Poll(t.Context())
	want = map[string]int{"Empty": 0, "Holding": 1, "Locked": 1, Unreachable: 1}
	if got := r.Peers(); !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	n.peers = nil
	r.Poll(ctx)
	if got := r.Peers(); !maps.Equal(got, want) {
		t.Errorf("a cancelled round changed the result to %v", got)
	}
}

func TestRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, n := testConfig(), new(network)
		r := New(state.New(cfg.KeyID, clock), cfg, cfg.Nodes[0], n, new(events))
		ctx, cancel := context.WithCancel(t.Context())
		go r.Run(ctx)

		rounds := func(want int) {
			t.Helper()
			synctest.Wait()
			n.mu.Lock()
			defer n.mu.Unlock()
			if got := len(n.calls); got != want*3 {
				t.Errorf("%d calls, want %d", got, want*3)
			}
		}
		rounds(1) // immediately
		time.Sleep(pollInterval - time.Millisecond)
		rounds(1)
		time.Sleep(time.Millisecond)
		rounds(2)
		cancel()
		time.Sleep(2 * pollInterval)
		rounds(2)
	})
}
