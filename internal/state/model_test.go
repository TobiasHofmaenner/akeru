package state

import (
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
)

// The model test runs 3 to 6 machines in a simulated network and drives them with random commands and failures. The code
// under test is Machine. The simulation adds what the packages replicate and control and the client do around it.
//
// A long run: go test ./internal/state -run TestModel -model-runs 1000000 -model-seed 1000000 -timeout 0
var (
	modelRuns = flag.Uint64("model-runs", 1000, "number of runs of TestModel")
	modelSeed = flag.Uint64("model-seed", 1, "seed of the first run of TestModel, the following runs count up")
)

func TestModel(t *testing.T) {
	seen := map[string]int{}
	for seed := *modelSeed; seed < *modelSeed+*modelRuns; seed++ {
		if err := simulate(seed, seen, nil); err != nil {
			simulate(seed, map[string]int{}, t.Logf) // the same run again, now with every step
			t.Fatalf("seed %d: %v\nrepeat: go test ./internal/state -run TestModel -model-runs 1 -model-seed %d", seed, err, seed)
		}
	}
	t.Logf("%d runs: %v", *modelRuns, seen)
	if *modelRuns < 1000 {
		return
	}
	// A model that does not reach the interesting situations proves nothing.
	for _, s := range []string{
		seenLastLock, seenAllLocked, seenAllHolding, seenAllEmpty, seenCopied, seenLateCopy, seenRefusedUnlock, seenRepeatedUnlock,
		seenRescue, seenStoppedRescue,
	} {
		if seen[s] == 0 {
			t.Errorf("no run reached: %s", s)
		}
	}
}

const (
	seenLastLock       = "ended with a known lock as last command"
	seenAllLocked      = "ended Locked"
	seenAllHolding     = "ended Holding"
	seenAllEmpty       = "ended Empty"
	seenCopied         = "key copied"
	seenLateCopy       = "late copy refused"
	seenRefusedUnlock  = "unlock refused"
	seenRepeatedUnlock = "repeated unlock accepted"
	seenRescue         = "rescue delivered the key"
	seenStoppedRescue  = "rescue stopped by a lock"
)

// stepTime passes with every step of the simulation.
const stepTime = time.Second

// instance is one running process. A restart replaces it.
type instance struct {
	id   int
	m    *Machine
	last Pair // to see that the pair never goes back

	// lockKnown is set when the instance knows a lock that was given after the last unlock.
	lockKnown bool

	// polling is set during a poll round, including the copy at its end. reachable then has the pair that every peer had at
	// the start of the round, for the peers that did not restart and were connected during the whole round.
	polling   bool
	reachable map[*instance]Pair
}

type sim struct {
	rng  *rand.Rand
	logf func(string, ...any)
	seen map[string]int
	err  error // the first violation

	now  time.Time
	skew time.Duration // greatest difference of a clock from now
	key  masterkey.Key

	nodes   []*instance
	cut     map[[2]int]bool // interrupted connections, lower ID first
	pending []func()        // requests and answers in flight, they arrive in any order

	unlocks []int64       // the epoch of every unlock run
	highest int64         // the highest of them
	locks   map[Pair]bool // the pairs of the locks that count as last command
}

func simulate(seed uint64, seen map[string]int, logf func(string, ...any)) error {
	s := &sim{
		rng:   rand.New(rand.NewPCG(seed, 0)),
		logf:  logf,
		seen:  seen,
		now:   time.UnixMilli(1_000_000_000_000),
		skew:  stepTime / 3, // the clocks agree on the order of two steps
		key:   masterkey.Generate(),
		cut:   map[[2]int]bool{},
		locks: map[Pair]bool{},
	}
	if s.rng.IntN(3) == 0 {
		s.skew = 50 * stepTime // they do not
	}
	s.nodes = make([]*instance, 3+s.rng.IntN(4))
	for id := range s.nodes {
		s.start(id)
	}
	for range 50 + s.rng.IntN(300) {
		s.step()
	}
	switch s.rng.IntN(3) {
	case 0:
		s.lock()
	case 1:
		s.unlock()
	}
	s.check()
	s.converge()
	return s.err
}

func (s *sim) trace(format string, args ...any) {
	if s.logf != nil {
		s.logf(format, args...)
	}
}

func (s *sim) fail(format string, args ...any) {
	if s.err == nil {
		s.err = fmt.Errorf(format, args...)
	}
}

// clock is the clock of all machines and of the client. Every reading is wrong by another amount.
func (s *sim) clock() time.Time {
	return s.now.Add(time.Duration(s.rng.Int64N(2*int64(s.skew)+1)) - s.skew)
}

// ordered reports whether the clocks agree on the order of two steps.
func (s *sim) ordered() bool { return 2*s.skew < stepTime }

func (s *sim) start(id int) {
	s.nodes[id] = &instance{id: id, m: New(s.key.ID(), s.clock)}
}

// step does one random thing. Most of the time a request or an answer arrives, so that poll rounds come to an end.
func (s *sim) step() {
	if len(s.pending) > 0 && s.rng.IntN(100) < 80 {
		s.arrive()
		return
	}
	n := s.nodes[s.rng.IntN(len(s.nodes))]
	switch r := s.rng.IntN(100); {
	case r < 55:
		if !n.polling {
			s.poll(n)
		}
	case r < 60:
		s.unlock()
	case r < 65:
		s.rescue()
	case r < 72:
		if len(s.unlocks) > 0 { // akeructl repeats, also an older run that did not end
			s.deliver(n.id, s.unlocks[s.rng.IntN(len(s.unlocks))])
		}
	case r < 79:
		s.lock()
	case r < 90:
		s.changeNetwork()
	default:
		s.trace("restart of %d", n.id)
		s.start(n.id)
		s.lost(func(a, b *instance) bool { return a == n || b == n })
	}
	s.check()
}

// arrive handles one random request or answer.
func (s *sim) arrive() {
	i := s.rng.IntN(len(s.pending))
	f := s.pending[i]
	s.pending[i] = s.pending[len(s.pending)-1]
	s.pending = s.pending[:len(s.pending)-1]
	f()
	s.check()
}

// check verifies what holds after every step, and lets the time pass.
func (s *sim) check() {
	for _, n := range s.nodes {
		snap := n.m.Snapshot()
		held, _ := n.m.Held()
		if held != (snap.State == Holding) || held && snap.Pair.Locked {
			s.fail("instance %d is %v and holds a key: %v", n.id, snap, held)
		}
		if n.last.Wins(snap.Pair) {
			s.fail("the pair of instance %d went back from %v to %v", n.id, n.last, snap.Pair)
		}
		n.last = snap.Pair
		if s.locks[snap.Pair] {
			n.lockKnown = true
		}
	}
	s.now = s.now.Add(stepTime)
}

// Network

func (s *sim) connected(a, b int) bool { return !s.cut[[2]int{min(a, b), max(a, b)}] }

// changeNetwork interrupts or restores one connection, separates the instances into two groups, or connects all.
func (s *sim) changeNetwork() {
	kind := s.rng.IntN(4)
	groups := s.rng.IntN(1 << len(s.nodes))
	x, y := s.rng.IntN(len(s.nodes)), s.rng.IntN(len(s.nodes))
	for b := range s.nodes {
		for a := range b {
			switch link := [2]int{a, b}; kind {
			case 0, 1:
				s.cut[link] = groups>>a&1 != groups>>b&1
			case 2:
				if a == min(x, y) && b == max(x, y) {
					s.cut[link] = !s.cut[link]
				}
			case 3:
				delete(s.cut, link)
			}
		}
	}
	s.trace("interrupted: %v", s.cut)
	s.lost(func(a, b *instance) bool { return !s.connected(a.id, b.id) })
}

// lost removes the peers to which a connection did not exist all the time.
func (s *sim) lost(match func(a, b *instance) bool) {
	for _, n := range s.nodes {
		for peer := range n.reachable {
			if match(n, peer) {
				delete(n.reachable, peer)
			}
		}
	}
}

// call sends a request from n to the instance with the given ID. handle runs there if the request arrives, done runs at n
// with the answer. A restart of n ends the call.
func call[T any](s *sim, n *instance, to int, handle func(*Machine) (T, bool), done func(answer T, ok bool)) {
	s.pending = append(s.pending, func() {
		var answer T
		ok := s.connected(n.id, to)
		if ok {
			answer, ok = handle(s.nodes[to].m)
		}
		s.pending = append(s.pending, func() {
			if s.nodes[n.id] == n {
				done(answer, ok)
			}
		})
	})
}

// Replication, as in 5.1 no. 6 and 7

func (s *sim) poll(n *instance) {
	n.polling = true
	n.reachable = map[*instance]Pair{}
	type answer struct {
		from int
		Snapshot
	}
	var answers []answer
	waiting := len(s.nodes) - 1
	for _, peer := range s.nodes {
		if peer == n {
			continue
		}
		if s.connected(n.id, peer.id) {
			n.reachable[peer] = peer.m.Snapshot().Pair
		}
		status := func(m *Machine) (Snapshot, bool) { return m.Snapshot(), true }
		call(s, n, peer.id, status, func(a Snapshot, ok bool) {
			if ok {
				answers = append(answers, answer{peer.id, a})
			}
			if waiting--; waiting > 0 {
				return
			}
			var winner Pair
			for _, a := range answers {
				if a.Pair.Wins(winner) {
					winner = a.Pair
				}
			}
			own := n.m.Adopt(winner)
			s.trace("%d adopts %v: %v", n.id, winner, own)
			s.checkRound(n, "finished a poll")
			for _, a := range answers {
				if own.State == Empty && a.State == Holding && a.Pair == own.Pair {
					s.copyKey(n, a.from)
					return
				}
			}
			n.polling = false
		})
	}
}

func (s *sim) copyKey(n *instance, from int) {
	type answer struct {
		pair Pair
		key  masterkey.Key
	}
	handle := func(m *Machine) (a answer, ok bool) {
		a.pair = m.Snapshot().Pair
		err := m.Use(func(k masterkey.Key) error { a.key = clone(k); return nil })
		return a, err == nil
	}
	call(s, n, from, handle, func(a answer, ok bool) {
		n.polling = false
		if !ok {
			return
		}
		before := n.m.Snapshot()
		own, err := n.m.Copied(a.pair, a.key)
		s.trace("%d copied the key with %v from %d: %v, %v", n.id, a.pair, from, own, err)
		switch {
		case err == nil:
			s.seen[seenCopied]++
			if before != (Snapshot{Empty, a.pair}) {
				s.fail("instance %d was %v and accepted a key with %v", n.id, before, a.pair)
			}
			s.checkRound(n, "copied the key")
		case errors.Is(err, ErrPair):
			s.seen[seenLateCopy]++
		default:
			s.fail("instance %d refuses a copied key: %v", n.id, err)
		}
	})
}

// checkRound verifies that n knows everything that its reachable peers knew when its poll round began. This limits the time
// until a lock arrives, and forbids to copy a key without asking everyone before.
func (s *sim) checkRound(n *instance, action string) {
	own := n.m.Snapshot().Pair
	for peer, pair := range n.reachable {
		if pair.Wins(own) {
			s.fail("instance %d %s and has %v, but could reach instance %d with %v", n.id, action, own, peer.id, pair)
		}
	}
}

// Commands, as in 5.1 no. 2 to 5

// someInstances returns the IDs that a command can reach.
func (s *sim) someInstances() []int {
	return s.rng.Perm(len(s.nodes))[:s.rng.IntN(len(s.nodes)+1)]
}

// unlock starts a run of akeructl. Its epoch is chosen once. The run counts as last command from this moment, not from the
// arrival of its requests.
func (s *sim) unlock() {
	reached := s.someInstances()
	epoch := s.clock().UnixMilli()
	for _, id := range reached {
		epoch = max(epoch, s.nodes[id].m.Snapshot().Pair.Epoch+1)
	}
	s.trace("unlock with epoch %d for %v", epoch, reached)
	s.unlocks = append(s.unlocks, epoch)
	s.highest = max(s.highest, epoch)
	clear(s.locks)
	for _, n := range s.nodes {
		n.lockKnown = false
	}
	for _, id := range reached {
		s.deliver(id, epoch)
	}
}

// rescue does one round of akeructl rescue (4.2). It is not a decision and does not count as a command: if it could remove
// a lock, a run would end with a known lock and an instance that is not Locked.
func (s *sim) rescue() {
	reached := s.someInstances()
	var epoch int64
	var lock Pair
	for _, id := range reached {
		if p := s.nodes[id].m.Snapshot().Pair; !p.Locked {
			epoch = max(epoch, p.Epoch)
		} else if p.Wins(lock) {
			lock = p
		}
	}
	s.trace("rescue with epoch %d for %v, the newest lock there is %v", epoch, reached, lock)
	if lock.Wins(Pair{Epoch: epoch}) {
		s.seen[seenStoppedRescue]++
		return
	}
	for _, id := range reached {
		if s.nodes[id].m.Snapshot().State == Empty {
			s.seen[seenRescue]++
			s.deliver(id, epoch)
		}
	}
}

// deliver sends the request of an unlock run or a rescue to one instance.
func (s *sim) deliver(id int, epoch int64) {
	s.pending = append(s.pending, func() {
		before := s.nodes[id].m.Snapshot()
		after, err := s.nodes[id].m.Unlock(epoch, clone(s.key))
		s.trace("unlock with epoch %d arrives at %d: %v, %v", epoch, id, after, err)
		switch {
		case errors.Is(err, ErrPair):
			s.seen[seenRefusedUnlock]++
		case err != nil || after != Snapshot{Holding, Pair{Epoch: epoch}}:
			s.fail("instance %d answers the unlock with epoch %d with %v, %v", id, epoch, after, err)
		case before.Pair.Epoch == epoch:
			s.seen[seenRepeatedUnlock]++
		}
	})
}

// lock sends a lock to some instances. Each of them takes the time from its own clock, so the lock counts as last command
// from its arrival.
//
// If the clocks do not agree on the order of commands, an older unlock can win over the lock at instances that the lock did
// not reach (end of 5.1). Such a lock does not count.
func (s *sim) lock() {
	for _, id := range s.someInstances() {
		s.pending = append(s.pending, func() {
			after := s.nodes[id].m.Lock()
			s.trace("lock arrives at %d: %v", id, after)
			if after.State != Locked {
				s.fail("instance %d answers a lock with %v", id, after)
			}
			if s.ordered() || after.Pair.Epoch >= s.highest {
				s.locks[after.Pair] = true
			}
		})
	}
}

// The end of a run

// converge connects all instances, lets everything in flight arrive, and verifies the result: the pairs and the locks after
// one poll round of everyone, the states after a second one, because a holder may have to adopt the pair before others can
// copy from it.
func (s *sim) converge() {
	clear(s.cut)
	for len(s.pending) > 0 {
		s.arrive()
	}

	var winner Pair
	held, lockKnown := false, false
	for _, n := range s.nodes {
		snap := n.m.Snapshot()
		if snap.Pair.Wins(winner) {
			winner = snap.Pair
		}
		held = held || snap.State == Holding
		lockKnown = lockKnown || n.lockKnown
	}
	want := Snapshot{Empty, winner}
	switch {
	case winner.Locked:
		want.State = Locked
		s.seen[seenAllLocked]++
	case held:
		want.State = Holding
		s.seen[seenAllHolding]++
	default:
		s.seen[seenAllEmpty]++
	}
	s.trace("all connected, expected is %v, lock is the last command and known: %v", want, lockKnown)

	s.pollAll(winner)
	for _, n := range s.nodes {
		got := n.m.Snapshot()
		if got.Pair != winner {
			s.fail("after one round instance %d has %v instead of %v", n.id, got.Pair, winner)
		}
		if lockKnown && got.State != Locked {
			s.fail("the last command is a lock and was known, but instance %d is %v", n.id, got)
		}
	}
	if lockKnown {
		s.seen[seenLastLock]++
	}
	s.pollAll(winner)
	for _, n := range s.nodes {
		if got := n.m.Snapshot(); got != want {
			s.fail("after two rounds instance %d is %v instead of %v", n.id, got, want)
		}
	}
}

// pollAll lets every instance do one poll round, all at the same time. During a lock, unlock runs that began earlier go on.
func (s *sim) pollAll(winner Pair) {
	for _, n := range s.nodes {
		s.poll(n)
	}
	for len(s.pending) > 0 {
		s.arrive()
		if winner.Locked && len(s.unlocks) > 0 && s.rng.IntN(10) == 0 {
			epoch := s.unlocks[s.rng.IntN(len(s.unlocks))]
			if !(Pair{Epoch: epoch}).Wins(winner) {
				s.deliver(s.rng.IntN(len(s.nodes)), epoch)
			}
		}
	}
}
