package state

import (
	"bytes"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
)

// clockTime is the time of the injected clock in the table tests, in milliseconds since 1970.
const clockTime = 1000

func clock() time.Time { return time.UnixMilli(clockTime) }

func clone(k masterkey.Key) masterkey.Key {
	c, err := masterkey.New(bytes.Clone(k.Bytes()))
	if err != nil {
		panic(err)
	}
	return c
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func unlocked(epoch int64) Pair { return Pair{Epoch: epoch} }
func locked(epoch int64) Pair   { return Pair{Epoch: epoch, Locked: true} }

// machineIn returns a machine that is in the given state, together with the key it holds, if any.
func machineIn(t *testing.T, accepted masterkey.Key, s Snapshot) (*Machine, masterkey.Key) {
	t.Helper()
	m := New(accepted.ID(), clock)
	m.Adopt(s.Pair)
	var key masterkey.Key
	if s.State == Holding {
		key = clone(accepted)
		if _, err := m.Copied(s.Pair, key); err != nil {
			t.Fatal(err)
		}
	}
	if got := m.Snapshot(); got != s {
		t.Fatalf("the machine starts with %v, want %v", got, s)
	}
	return m, key
}

func TestWins(t *testing.T) {
	ascending := []Pair{unlocked(0), locked(0), unlocked(1), locked(1), unlocked(1 << 41), locked(1 << 41)}
	for i, p := range ascending {
		for j, q := range ascending {
			if got := p.Wins(q); got != (i > j) {
				t.Errorf("%v wins over %v: %v", p, q, got)
			}
		}
	}
}

func TestNew(t *testing.T) {
	m := New(masterkey.Generate().ID(), clock)
	if got := m.Snapshot(); got != (Snapshot{Empty, unlocked(0)}) {
		t.Errorf("a new machine is %v", got)
	}
	if held, _ := m.Held(); held {
		t.Error("a new machine holds a key")
	}
	err := m.Use(func(masterkey.Key) error {
		t.Error("f was called without a key")
		return nil
	})
	if !errors.Is(err, masterkey.ErrNoKey) {
		t.Errorf("Use without a key: %v", err)
	}
}

func TestUnlock(t *testing.T) {
	accepted := masterkey.Generate()
	tests := []struct {
		name  string
		start Snapshot
		epoch int64
		wrong bool // another master key
		want  Snapshot
		err   error
	}{
		{"after a restart", Snapshot{Empty, unlocked(0)}, 7, false, Snapshot{Holding, unlocked(7)}, nil},
		{"higher than Empty", Snapshot{Empty, unlocked(5)}, 6, false, Snapshot{Holding, unlocked(6)}, nil},
		{"repeated to Empty", Snapshot{Empty, unlocked(5)}, 5, false, Snapshot{Holding, unlocked(5)}, nil},
		{"lower than Empty", Snapshot{Empty, unlocked(5)}, 4, false, Snapshot{Empty, unlocked(5)}, ErrPair},
		{"higher than Holding", Snapshot{Holding, unlocked(5)}, 6, false, Snapshot{Holding, unlocked(6)}, nil},
		{"repeated to Holding", Snapshot{Holding, unlocked(5)}, 5, false, Snapshot{Holding, unlocked(5)}, nil},
		{"lower than Holding", Snapshot{Holding, unlocked(5)}, 4, false, Snapshot{Holding, unlocked(5)}, ErrPair},
		{"higher than Locked", Snapshot{Locked, locked(5)}, 6, false, Snapshot{Holding, unlocked(6)}, nil},
		{"equal to Locked", Snapshot{Locked, locked(5)}, 5, false, Snapshot{Locked, locked(5)}, ErrPair},
		{"lower than Locked", Snapshot{Locked, locked(5)}, 4, false, Snapshot{Locked, locked(5)}, ErrPair},
		{"negative", Snapshot{Empty, unlocked(0)}, -1, false, Snapshot{Empty, unlocked(0)}, ErrPair},
		{"wrong key to Empty", Snapshot{Empty, unlocked(5)}, 6, true, Snapshot{Empty, unlocked(5)}, masterkey.ErrKeyID},
		{"wrong key to Holding", Snapshot{Holding, unlocked(5)}, 6, true, Snapshot{Holding, unlocked(5)}, masterkey.ErrKeyID},
		{"wrong key to Locked", Snapshot{Locked, locked(5)}, 6, true, Snapshot{Locked, locked(5)}, masterkey.ErrKeyID},
		{"wrong key and lower", Snapshot{Locked, locked(5)}, 4, true, Snapshot{Locked, locked(5)}, ErrPair},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, before := machineIn(t, accepted, tt.start)
			key := clone(accepted)
			if tt.wrong {
				key = masterkey.Generate()
			}
			got, err := m.Unlock(tt.epoch, key)
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Errorf("got %v, %v, want %v, %v", got, err, tt.want, tt.err)
			}
			if now := m.Snapshot(); now != got {
				t.Errorf("Unlock returned %v, the machine is %v", got, now)
			}
			// Exactly one copy may remain: the one that was held before, or else the new one if it was accepted.
			if tt.start.State == Holding && before.Empty() {
				t.Error("the key that was held before is overwritten")
			}
			if keep := tt.start.State != Holding && tt.err == nil; key.Empty() == keep {
				t.Errorf("the delivered key is overwritten: %v", key.Empty())
			}
		})
	}
}

func TestLock(t *testing.T) {
	accepted := masterkey.Generate()
	tests := []struct {
		name  string
		start Snapshot
		want  Pair
	}{
		{"Empty", Snapshot{Empty, unlocked(0)}, locked(clockTime)},
		{"Holding", Snapshot{Holding, unlocked(5)}, locked(clockTime)},
		{"Holding, own clock is late", Snapshot{Holding, unlocked(clockTime + 5)}, locked(clockTime + 5)},
		{"Locked", Snapshot{Locked, locked(5)}, locked(clockTime)},
		{"Locked, own clock is late", Snapshot{Locked, locked(clockTime + 5)}, locked(clockTime + 5)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, key := machineIn(t, accepted, tt.start)
			_, changed := m.Held()
			if got := m.Lock(); got != (Snapshot{Locked, tt.want}) || m.Snapshot() != got {
				t.Errorf("got %v, then %v, want %v", got, m.Snapshot(), tt.want)
			}
			if !key.Empty() {
				t.Error("the key is not overwritten")
			}
			if err := m.Use(func(masterkey.Key) error { return nil }); !errors.Is(err, masterkey.ErrNoKey) {
				t.Errorf("Use after Lock: %v", err)
			}
			if held, _ := m.Held(); held || isClosed(changed) != (tt.start.State == Holding) {
				t.Errorf("held %v, change signalled %v", held, isClosed(changed))
			}
		})
	}
}

func TestMaxEpoch(t *testing.T) {
	if want := time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli(); MaxEpoch != want {
		t.Errorf("got %d, want %d", MaxEpoch, want)
	}
}

// A lock works with every clock, and an unlock can always follow.
func TestLockWithImpossibleClock(t *testing.T) {
	accepted := masterkey.Generate()
	for now, want := range map[int64]int64{MaxEpoch - 1: MaxEpoch - 1, MaxEpoch: 5, 1 << 62: 5, -1: 5} {
		m := New(accepted.ID(), func() time.Time { return time.UnixMilli(now) })
		if _, err := m.Unlock(5, clone(accepted)); err != nil {
			t.Fatal(err)
		}
		if got := m.Lock(); got != (Snapshot{Locked, locked(want)}) {
			t.Errorf("clock %d: got %v, want epoch %d", now, got, want)
		}
	}
}

// The end of an instance overwrites the key, but is no lock.
func TestForget(t *testing.T) {
	m, key := machineIn(t, masterkey.Generate(), Snapshot{Holding, unlocked(5)})
	m.Forget()
	if got := m.Snapshot(); got != (Snapshot{Empty, unlocked(5)}) || !key.Empty() {
		t.Errorf("got %v, key overwritten %v", got, key.Empty())
	}
}

func TestAdopt(t *testing.T) {
	accepted := masterkey.Generate()
	tests := []struct {
		name   string
		start  Snapshot
		winner Pair
		want   Snapshot
	}{
		{"no peer answered", Snapshot{Empty, unlocked(0)}, Pair{}, Snapshot{Empty, unlocked(0)}},
		{"Empty, newer unlock", Snapshot{Empty, unlocked(5)}, unlocked(6), Snapshot{Empty, unlocked(6)}},
		{"Empty, newer lock", Snapshot{Empty, unlocked(5)}, locked(6), Snapshot{Locked, locked(6)}},
		{"Empty, equal lock", Snapshot{Empty, unlocked(5)}, locked(5), Snapshot{Locked, locked(5)}},
		{"Empty, older lock", Snapshot{Empty, unlocked(5)}, locked(4), Snapshot{Empty, unlocked(5)}},
		{"Holding, newer unlock", Snapshot{Holding, unlocked(5)}, unlocked(6), Snapshot{Holding, unlocked(6)}},
		{"Holding, same pair", Snapshot{Holding, unlocked(5)}, unlocked(5), Snapshot{Holding, unlocked(5)}},
		{"Holding, newer lock", Snapshot{Holding, unlocked(5)}, locked(6), Snapshot{Locked, locked(6)}},
		{"Holding, equal lock", Snapshot{Holding, unlocked(5)}, locked(5), Snapshot{Locked, locked(5)}},
		{"Holding, older lock", Snapshot{Holding, unlocked(5)}, locked(4), Snapshot{Holding, unlocked(5)}},
		{"Locked, newer unlock", Snapshot{Locked, locked(5)}, unlocked(6), Snapshot{Empty, unlocked(6)}},
		{"Locked, equal unlock", Snapshot{Locked, locked(5)}, unlocked(5), Snapshot{Locked, locked(5)}},
		{"Locked, newer lock", Snapshot{Locked, locked(5)}, locked(6), Snapshot{Locked, locked(6)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, key := machineIn(t, accepted, tt.start)
			if got := m.Adopt(tt.winner); got != tt.want || m.Snapshot() != got {
				t.Errorf("got %v, then %v, want %v", got, m.Snapshot(), tt.want)
			}
			if tt.start.State == Holding && key.Empty() != (tt.want.State != Holding) {
				t.Errorf("the key is overwritten: %v", key.Empty())
			}
		})
	}
}

func TestCopied(t *testing.T) {
	accepted := masterkey.Generate()
	tests := []struct {
		name  string
		start Snapshot
		from  Pair
		wrong bool // another master key
		want  Snapshot
		err   error
	}{
		{"same pair", Snapshot{Empty, unlocked(5)}, unlocked(5), false, Snapshot{Holding, unlocked(5)}, nil},
		{"older pair", Snapshot{Empty, unlocked(5)}, unlocked(4), false, Snapshot{Empty, unlocked(5)}, ErrPair},
		{"newer pair", Snapshot{Empty, unlocked(5)}, unlocked(6), false, Snapshot{Empty, unlocked(5)}, ErrPair},
		{"no poll before", Snapshot{Empty, unlocked(0)}, unlocked(5), false, Snapshot{Empty, unlocked(0)}, ErrPair},
		{"locked at the same epoch", Snapshot{Locked, locked(5)}, unlocked(5), false, Snapshot{Locked, locked(5)}, ErrPair},
		{"locked, and the pair says so", Snapshot{Locked, locked(5)}, locked(5), false, Snapshot{Locked, locked(5)}, ErrPair},
		{"unlocked in the meantime", Snapshot{Holding, unlocked(5)}, unlocked(5), false, Snapshot{Holding, unlocked(5)}, ErrPair},
		{"wrong key", Snapshot{Empty, unlocked(5)}, unlocked(5), true, Snapshot{Empty, unlocked(5)}, masterkey.ErrKeyID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, before := machineIn(t, accepted, tt.start)
			key := clone(accepted)
			if tt.wrong {
				key = masterkey.Generate()
			}
			got, err := m.Copied(tt.from, key)
			if got != tt.want || !errors.Is(err, tt.err) || m.Snapshot() != got {
				t.Errorf("got %v, %v, then %v, want %v, %v", got, err, m.Snapshot(), tt.want, tt.err)
			}
			if key.Empty() != (tt.err != nil) {
				t.Errorf("the copied key is overwritten: %v", key.Empty())
			}
			if tt.start.State == Holding && before.Empty() {
				t.Error("the key that was held before is overwritten")
			}
		})
	}
}

// A lock, given or learned, is complete only when the last handler has finished with the key (5.2).
func TestLockWaitsForUse(t *testing.T) {
	for name, lock := range map[string]func(*Machine) Snapshot{
		"Lock":  (*Machine).Lock,
		"Adopt": func(m *Machine) Snapshot { return m.Adopt(locked(6)) },
	} {
		t.Run(name, func(t *testing.T) {
			m, key := machineIn(t, masterkey.Generate(), Snapshot{Holding, unlocked(5)})
			inUse, finish, used := make(chan struct{}), make(chan struct{}), make(chan error)
			go func() {
				used <- m.Use(func(k masterkey.Key) error {
					close(inUse)
					<-finish
					if k.Empty() {
						return errors.New("the key was overwritten while it was in use")
					}
					return nil
				})
			}()
			<-inUse
			done := make(chan Snapshot, 1)
			go func() { done <- lock(m) }()
			for len(done) == 0 && m.mu.TryLock() { // succeeds until the lock has begun
				m.mu.Unlock()
				runtime.Gosched()
			}
			if len(done) != 0 {
				t.Error("the lock was confirmed while the key was in use")
			}
			close(finish)
			if err := <-used; err != nil {
				t.Error(err)
			}
			if got := <-done; got.State != Locked || !key.Empty() {
				t.Errorf("got %v, key overwritten %v", got, key.Empty())
			}
		})
	}
}

// All methods at the same time. The race detector and the rules that hold for every single snapshot find the errors.
func TestConcurrently(t *testing.T) {
	accepted := masterkey.Generate()
	id := accepted.ID()
	var ticks sync.Mutex
	epoch := int64(0)
	next := func() int64 {
		ticks.Lock()
		defer ticks.Unlock()
		epoch++
		return epoch
	}
	m := New(id, func() time.Time { return time.UnixMilli(next()) })

	const rounds = 300
	var wg sync.WaitGroup
	repeat := func(f func()) {
		wg.Go(func() {
			for range rounds {
				f()
			}
		})
	}
	repeat(func() {
		if _, err := m.Unlock(next(), clone(accepted)); err != nil && !errors.Is(err, ErrPair) {
			t.Error(err)
		}
	})
	repeat(func() {
		if s := m.Lock(); s.State != Locked {
			t.Errorf("Lock returned %v", s)
		}
	})
	repeat(func() {
		s := m.Adopt(unlocked(next()))
		if _, err := m.Copied(s.Pair, clone(accepted)); err != nil && !errors.Is(err, ErrPair) {
			t.Error(err)
		}
	})
	for range 2 {
		var last Pair
		repeat(func() {
			s := m.Snapshot()
			if s.Pair.Locked != (s.State == Locked) {
				t.Errorf("state and pair do not fit: %v", s)
			}
			if last.Wins(s.Pair) {
				t.Errorf("the pair went back from %v to %v", last, s.Pair)
			}
			last = s.Pair
		})
	}
	repeat(func() {
		err := m.Use(func(k masterkey.Key) error {
			if k.ID() != id {
				t.Error("Use lends a key that is not complete")
			}
			return nil
		})
		if err != nil && !errors.Is(err, masterkey.ErrNoKey) {
			t.Error(err)
		}
		m.Held()
	})
	wg.Wait()

	if s := m.Lock(); s.State != Locked {
		t.Errorf("after the last lock: %v", s)
	}
	if held, _ := m.Held(); held {
		t.Error("a key is held after the last lock")
	}
}
