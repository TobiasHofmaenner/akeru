// Package state decides whether an instance holds the master key. It contains the rules of section 5 of the design and
// nothing else: no network, no files, no time except the injected clock.
package state

import (
	"errors"
	"sync"
	"time"
	"uuid"

	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
)

// MaxEpoch is the highest epoch, the beginning of the year 2200 (5.1 no. 8). The control API, its client and akeructl
// refuse anything above, so that no mistake and no malformed answer can create a decision that nothing wins over.
const MaxEpoch int64 = 7_258_118_400_000

// Pair is the last decision an instance knows.
type Pair struct {
	Epoch  int64 // milliseconds since 1970
	Locked bool
}

// Wins reports whether p replaces q: the higher epoch wins, and at equal epochs the locked pair. A pair does not win over
// itself.
func (p Pair) Wins(q Pair) bool {
	if p.Epoch != q.Epoch {
		return p.Epoch > q.Epoch
	}
	return p.Locked && !q.Locked
}

// State is one of Empty, Holding and Locked. Its value is the text that the control API and the metrics show.
type State string

// The states of an instance.
const (
	Empty   State = "Empty"
	Holding State = "Holding"
	Locked  State = "Locked"
)

// Snapshot is the state and the pair of an instance at one moment.
type Snapshot struct {
	State State
	Pair  Pair
}

// ErrPair means that the pair of the instance does not permit the change.
var ErrPair = errors.New("the instance knows a pair that wins")

// Machine is the state machine of one instance. All methods may be called concurrently.
//
// Every method that takes a key takes it over: the machine keeps it or overwrites it, and the caller must not use it any
// more.
//
// The state is not stored: it follows from the pair and from whether the slot holds a key. A locked pair and a held key
// never exist together outside a method that changes them.
type Machine struct {
	slot *masterkey.Slot
	now  func() time.Time

	mu   sync.Mutex // held during every change of the pair or the slot, also while a change waits for users of the key
	pair Pair       // never replaced by a pair that loses against it
}

// New returns a machine in state Empty with the pair (0, not locked). It accepts only the key with the given ID, and lends
// node keys for the given nodes.
func New(accepted masterkey.ID, now func() time.Time, nodes ...uuid.UUID) *Machine {
	return &Machine{slot: masterkey.NewSlot(accepted, nodes...), now: now}
}

// Snapshot returns the current state and pair. While a lock waits for users of the key, Snapshot waits too: it never
// reports Locked before the key is overwritten.
func (m *Machine) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshot()
}

// snapshot needs m.mu.
func (m *Machine) snapshot() Snapshot {
	s := Snapshot{State: Empty, Pair: m.pair}
	if held, _ := m.slot.Held(); held {
		s.State = Holding
	} else if m.pair.Locked {
		s.State = Locked
	}
	return s
}

// Unlock applies an unlock command (5.1 no. 4). Without a change it returns ErrPair or masterkey.ErrKeyID, in this order.
// The snapshot is the resulting one in every case.
func (m *Machine) Unlock(epoch int64, key masterkey.Key) (Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	command := Pair{Epoch: epoch}
	if m.pair.Wins(command) {
		key.Wipe()
		return m.snapshot(), ErrPair
	}
	// The key first: a wrong one must not change the pair.
	if err := m.slot.Put(key); err != nil {
		return m.snapshot(), err
	}
	m.pair = command
	return m.snapshot(), nil
}

// Lock applies a lock command (5.1 no. 5). When it returns, the key is overwritten and nobody uses it any more.
//
// A lock is never refused. A clock at or above MaxEpoch is ignored, and the lock wins with the epoch that the instance
// knows. With MaxEpoch instead, no unlock could follow.
func (m *Machine) Lock() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	epoch := m.pair.Epoch
	if now := m.now().UnixMilli(); now < MaxEpoch {
		epoch = max(epoch, now)
	}
	m.pair = Pair{Epoch: epoch, Locked: true}
	m.slot.Clear()
	return m.snapshot()
}

// Forget overwrites the key when the instance ends. It is no decision: the pair stays, and another instance can still hand
// out the key.
func (m *Machine) Forget() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.slot.Clear()
}

// Adopt applies the winning pair of a finished poll of all peers. A pair that does not win over the own one changes
// nothing. If it is locked, the key is overwritten when Adopt returns.
//
// It must be called once per round with the winner of the round, not once per answer: an instance in state Holding would
// otherwise drop its key because of an old lock, although the same round also contains the unlock that came after it.
func (m *Machine) Adopt(winner Pair) Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	if winner.Wins(m.pair) {
		m.pair = winner
		if winner.Locked {
			m.slot.Clear()
		}
	}
	return m.snapshot()
}

// Copied hands over a key that was copied from a peer with the given pair (5.1 no. 7). It returns ErrPair unless the
// machine is still in state Empty with the same pair, or masterkey.ErrKeyID.
//
// The caller asks for the key only after the Adopt of a finished poll. As pairs never go back, an equal pair here means
// that nothing was decided since then.
func (m *Machine) Copied(from Pair, key masterkey.Key) (Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.snapshot(); s != (Snapshot{State: Empty, Pair: from}) {
		key.Wipe()
		return s, ErrPair
	}
	err := m.slot.Put(key)
	return m.snapshot(), err
}

// Use lends the key to f, see masterkey.Slot.Use. Outside state Holding it returns masterkey.ErrNoKey. f must not call
// other methods of the machine: a lock that waits for f would wait forever.
func (m *Machine) Use(f func(masterkey.Key) error) error {
	return m.slot.Use(f)
}

// UseNode is like Use, but lends only the key of one node.
func (m *Machine) UseNode(node uuid.UUID, f func(masterkey.NodeKey) error) error {
	return m.slot.UseNode(node, f)
}

// Held reports whether the state is Holding. The channel is closed when that changes.
func (m *Machine) Held() (held bool, changed <-chan struct{}) {
	return m.slot.Held()
}
