package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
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

func testKey() masterkey.Key {
	return must(masterkey.New(bytes.Repeat([]byte("k"), masterkey.Size)))
}

// fakeCluster has real state machines behind a fake network. A machine that is nil does not answer.
type fakeCluster struct {
	mu       sync.Mutex
	machines [3]*state.Machine
	keyID    [3]masterkey.ID
	unlocks  []int64 // epochs
}

func newFake() (*cluster, *fakeCluster) {
	cfg := must(config.Parse(fmt.Appendf(nil, `{
		"keyID": %q, "serverName": "keys.example.onion", "ports": {"kms": 4050, "control": 4051, "metrics": 4052},
		"nodes": [
			{"name": "node-0", "uuid": "8f1c6d6e-0000-4000-8000-000000000001", "addresses": ["192.0.2.10"]},
			{"name": "node-1", "uuid": "8f1c6d6e-0000-4000-8000-000000000002", "addresses": ["192.0.2.11"]},
			{"name": "node-2", "uuid": "8f1c6d6e-0000-4000-8000-000000000003", "addresses": ["192.0.2.12"]}
		],
		"rescueAddresses": ["192.0.2.50"], "clients": []
	}`, testKey().ID())))
	f := &fakeCluster{}
	for i := range f.machines {
		f.machines[i] = state.New(cfg.KeyID, time.Now, cfg.UUIDs()...)
		f.keyID[i] = cfg.KeyID
	}
	return &cluster{cfg: cfg, client: f}, f
}

var errNoAnswer = &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}

func (f *fakeCluster) find(a netip.AddrPort) (int, *state.Machine, error) {
	i := int(a.Addr().As4()[3]) - 10
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.machines[i] == nil {
		return i, nil, errNoAnswer
	}
	return i, f.machines[i], nil
}

func (f *fakeCluster) answer(i int, s state.Snapshot) control.Status {
	return control.Status{State: s.State, KeyID: f.keyID[i], Epoch: s.Pair.Epoch, Locked: s.Pair.Locked}
}

func (f *fakeCluster) Status(_ context.Context, a netip.AddrPort) (control.Status, error) {
	i, m, err := f.find(a)
	if err != nil {
		return control.Status{}, err
	}
	return f.answer(i, m.Snapshot()), nil
}

func (f *fakeCluster) Unlock(_ context.Context, a netip.AddrPort, epoch int64, key masterkey.Key) (control.Status, error) {
	f.mu.Lock()
	f.unlocks = append(f.unlocks, epoch)
	f.mu.Unlock()
	i, m, err := f.find(a)
	if err != nil {
		return control.Status{}, err
	}
	s, err := m.Unlock(epoch, must(masterkey.New(bytes.Clone(key.Bytes()))))
	if errors.Is(err, state.ErrPair) {
		return f.answer(i, s), &control.PairError{Status: f.answer(i, s)}
	}
	return f.answer(i, s), err
}

func (f *fakeCluster) Lock(_ context.Context, a netip.AddrPort) (control.Status, error) {
	i, m, err := f.find(a)
	if err != nil {
		return control.Status{}, err
	}
	return f.answer(i, m.Lock()), nil
}

func (f *fakeCluster) Key(context.Context, netip.AddrPort) (masterkey.Key, int64, error) {
	panic("akeructl never copies the key")
}

func TestNewEpoch(t *testing.T) {
	now := time.Now().UnixMilli()
	reported := func(epoch int64) answer {
		return answer{node: config.Node{Name: "node-1"}, status: control.Status{Epoch: epoch}}
	}
	if got := must(newEpoch([]answer{{}, reported(5)})); got < now || got > now+60_000 {
		t.Errorf("got %d, want the clock", got)
	}
	for _, ahead := range []int64{now + 3_600_000, state.MaxEpoch - 1} {
		if got := must(newEpoch([]answer{reported(ahead), {}})); got != ahead+1 {
			t.Errorf("got %d, want one more than the highest epoch", got)
		}
	}
	if got, err := newEpoch([]answer{reported(state.MaxEpoch)}); err == nil || !strings.Contains(err.Error(), "node-1 knows a decision") {
		t.Errorf("no epoch is left, but got %d, %v", got, err)
	}
	synctest.Test(t, func(t *testing.T) { // begins in the year 2000
		time.Sleep(time.Until(time.UnixMilli(state.MaxEpoch)))
		must(newEpoch(nil))
		time.Sleep(time.Millisecond)
		if got, err := newEpoch(nil); err == nil || !strings.Contains(err.Error(), "the clock of this machine is wrong, it shows the year 2") {
			t.Errorf("the clock is wrong, but got %d, %v", got, err)
		}
	})
}

// The delivery ends with a broken connection, although the instance has refused the certificate.
func TestReasonOfBrokenDelivery(t *testing.T) {
	cl, _ := newFake()
	alert := &net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}
	broken := &net.OpError{Op: "write", Net: "tcp", Err: errors.New("broken pipe")}
	timeout := &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
	const reason = "tls: bad certificate (does the cluster.json of the instance contain this client certificate?)"
	for _, tt := range []struct {
		before, delivery error
		want             string
	}{
		{alert, broken, reason},
		{alert, alert, reason},
		{alert, errNoAnswer, "connection refused"},
		{alert, timeout, "timeout"},
		{alert, control.ErrKeyID, control.ErrKeyID.Error()},
		{errNoAnswer, broken, "broken pipe"},
		{nil, broken, "broken pipe"},
	} {
		before := cl.ask(cl.cfg.Nodes[:1], func(netip.AddrPort) (control.Status, error) { return control.Status{}, tt.before })
		call := cl.withReason(before, func(netip.AddrPort) (control.Status, error) {
			if errors.Is(tt.delivery, control.ErrKeyID) {
				return control.Status{State: state.Empty}, tt.delivery
			}
			return control.Status{}, tt.delivery
		})
		got := cl.ask(cl.cfg.Nodes[:1], call)[0].err
		if got == nil || !strings.HasSuffix(got.Error(), tt.want) || strings.Count(got.Error(), "does the") > 1 {
			t.Errorf("%v, then %v: got %v", tt.before, tt.delivery, got)
		}
	}
}

func TestRepeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cl, f := newFake()
		missing := f.machines[2]
		f.machines[2] = nil
		time.AfterFunc(12*time.Second, func() {
			f.mu.Lock()
			f.machines[2] = missing
			f.mu.Unlock()
		})
		var out strings.Builder
		begin := time.Now()
		err := cl.repeat(t.Context(), &console{stdout: &out}, time.Minute, state.Holding, func(a netip.AddrPort) (control.Status, error) {
			return f.Unlock(t.Context(), a, 1000, testKey())
		})
		if err != nil || time.Since(begin) != 3*roundInterval {
			t.Errorf("ended after %s with %v", time.Since(begin), err)
		}
		if want := "node-0: confirmed, Holding\nnode-1: confirmed, Holding\nnode-2: not confirmed: dial tcp: connection refused\nnode-2: confirmed, Holding\n"; out.String() != want {
			t.Errorf("got %q, want %q", &out, want)
		}
	})
}

func TestRepeatEnds(t *testing.T) {
	call := func(f *fakeCluster) func(netip.AddrPort) (control.Status, error) {
		return func(a netip.AddrPort) (control.Status, error) {
			return f.Unlock(context.Background(), a, 1000, testKey())
		}
	}
	for name, tt := range map[string]struct {
		wait, interrupt, want time.Duration
	}{
		"one round":    {0, time.Hour, 0},
		"wait is over": {12 * time.Second, time.Hour, 12 * time.Second},
		"interrupt":    {time.Hour, 3 * time.Second, 3 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cl, f := newFake()
				f.machines[1] = nil
				ctx, cancel := context.WithTimeout(t.Context(), tt.interrupt)
				defer cancel()
				begin := time.Now()
				err := cl.repeat(ctx, &console{stdout: new(strings.Builder)}, tt.wait, state.Holding, call(f))
				if _, ok := errors.AsType[incompleteError](err); !ok || time.Since(begin) != tt.want {
					t.Errorf("ended after %s with %v", time.Since(begin), err)
				}
			})
		})
	}
	t.Run("newer lock", func(t *testing.T) {
		cl, f := newFake()
		f.machines[1].Lock()
		err := cl.repeat(t.Context(), &console{stdout: new(strings.Builder)}, time.Hour, state.Holding, call(f))
		if err == nil || !strings.Contains(err.Error(), "node-1 knows a newer decision: lock") {
			t.Errorf("got %v", err)
		}
	})
}

func newRescuer(cl *cluster, epoch int64) (*rescuer, *strings.Builder) {
	slot := masterkey.NewSlot(cl.cfg.KeyID, cl.cfg.UUIDs()...)
	if err := slot.Put(testKey()); err != nil {
		panic(err)
	}
	out := new(strings.Builder)
	return &rescuer{cluster: cl, epoch: epoch, slot: slot, progress: progress{out: out, shown: map[string]string{}}}, out
}

// Instances appear one after the other. All get the key with the epoch of the last unlock, and the run ends with the last one.
func TestRescueDelivers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cl, f := newFake()
		all := f.machines
		f.machines = [3]*state.Machine{0: all[0]}
		for i, after := range map[int]time.Duration{1: 7 * time.Second, 2: 12 * time.Second} {
			time.AfterFunc(after, func() {
				f.mu.Lock()
				defer f.mu.Unlock()
				f.machines[i] = all[i]
			})
		}
		r, _ := newRescuer(cl, 1000)
		begin := time.Now()
		if err := r.run(t.Context()); err != nil || time.Since(begin) != 3*roundInterval {
			t.Errorf("ended after %s with %v", time.Since(begin), err)
		}
		if !slices.Equal(f.unlocks, []int64{1000, 1000, 1000}) {
			t.Errorf("delivered with the epochs %v", f.unlocks)
		}
		for i, m := range f.machines {
			if s := m.Snapshot().State; s != state.Holding {
				t.Errorf("node-%d is %s", i, s)
			}
		}
	})
}

// A lock that was given before this run, but could not be seen at the start. rescue is not unlock and leaves it alone, even
// if the clock of its instance is far behind.
func TestRescueDoesNotRemoveOlderLock(t *testing.T) {
	cl, f := newFake()
	locked := state.New(cl.cfg.KeyID, func() time.Time { return time.UnixMilli(5) })
	locked.Lock()
	f.machines[0] = nil
	r, _ := newRescuer(cl, 0)
	if holding, err := r.round(t.Context()); err != nil || holding != 2 {
		t.Fatalf("got %d, %v", holding, err)
	}
	f.machines[0] = locked
	unlocks := len(f.unlocks)
	if _, err := r.round(t.Context()); err == nil || !strings.Contains(err.Error(), "the key was withdrawn: node-0 reports lock 1970-01-01") {
		t.Errorf("got %v", err)
	}
	if got, want := locked.Snapshot(), (state.Snapshot{State: state.Locked, Pair: state.Pair{Epoch: 5, Locked: true}}); got != want {
		t.Errorf("the lock was changed to %+v", got)
	}
	if len(f.unlocks) != unlocks {
		t.Error("the key was delivered in spite of the lock")
	}
	// The others hold the key with a pair that loses, so they withdraw it as soon as they learn of the lock.
	if s := f.machines[1].Adopt(locked.Snapshot().Pair); s.State != state.Locked {
		t.Errorf("node-1 is %s", s.State)
	}
}

// The rescue continues the last unlock: also if it learns of it only later, and if another instance still has an older lock.
func TestRescueContinuesLastUnlock(t *testing.T) {
	cl, f := newFake()
	older := state.New(cl.cfg.KeyID, func() time.Time { return time.UnixMilli(2000) })
	older.Lock()
	f.machines = [3]*state.Machine{f.machines[0], nil, nil}
	f.machines[0].Adopt(state.Pair{Epoch: 1000})
	r, out := newRescuer(cl, 0)
	if holding, err := r.round(t.Context()); err != nil || holding != 1 {
		t.Fatalf("got %d, %v", holding, err)
	}
	newer := state.New(cl.cfg.KeyID, time.Now)
	newer.Adopt(state.Pair{Epoch: 3000})
	f.machines[1], f.machines[2] = older, newer
	if holding, err := r.round(t.Context()); err != nil || holding != 2 {
		t.Errorf("got %d, %v", holding, err)
	}
	if !slices.Equal(f.unlocks, []int64{1000, 3000}) {
		t.Errorf("delivered with the epochs %v", f.unlocks)
	}
	if !strings.Contains(out.String(), "node-1: instance is locked and has not yet learned of the last unlock, lock 1970-01-01T00:00:02") {
		t.Errorf("got %q", out)
	}
}

// An interrupted round says nothing about the instances.
func TestRescueInterrupted(t *testing.T) {
	cl, _ := newFake()
	ctx, cancel := context.WithCancel(t.Context())
	r, out := newRescuer(cl, 0)
	r.client = interrupted{r.client, cancel}
	if err := r.run(ctx); err == nil || !strings.Contains(err.Error(), "interrupted, 0 of 3") {
		t.Errorf("got %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("got %q", out)
	}
}

type interrupted struct {
	control.Client
	cancel func()
}

func (i interrupted) Status(ctx context.Context, _ netip.AddrPort) (control.Status, error) {
	i.cancel()
	return control.Status{}, ctx.Err()
}

// No instance gets the key in a round in which another one reports a lock.
func TestRescueSeesLockFirst(t *testing.T) {
	cl, f := newFake()
	r, _ := newRescuer(cl, 1000)
	f.machines[2].Lock()
	if _, err := r.round(t.Context()); err == nil || !strings.Contains(err.Error(), "withdrawn: node-2 reports lock") {
		t.Errorf("got %v", err)
	}
	if len(f.unlocks) != 0 {
		t.Error("the key was delivered in spite of the lock")
	}
}

// The lock arrives between the status and the delivery.
func TestRescueSeesLockInAnswer(t *testing.T) {
	cl, _ := newFake()
	r, _ := newRescuer(cl, 1000)
	r.client = lateLock{r.client}
	if _, err := r.round(t.Context()); err == nil || !strings.Contains(err.Error(), "the key was withdrawn") {
		t.Errorf("got %v", err)
	}
}

type lateLock struct{ control.Client }

func (l lateLock) Unlock(ctx context.Context, a netip.AddrPort, epoch int64, key masterkey.Key) (control.Status, error) {
	if _, err := l.Lock(ctx, a); err != nil {
		return control.Status{}, err
	}
	return l.Client.Unlock(ctx, a, epoch, key)
}

func TestRescueReportsProblems(t *testing.T) {
	cl, f := newFake()
	r, out := newRescuer(cl, 1000)
	must(f.machines[0].Unlock(2000, testKey()))  // a newer unlock is as good
	f.keyID[1] = masterkey.ID{1}                 // another cluster.json
	f.machines[2].Adopt(state.Pair{Epoch: 3000}) // knows the newer unlock, but has lost the key
	holding, err := r.round(t.Context())
	if err != nil || holding != 2 {
		t.Errorf("got %d, %v", holding, err)
	}
	for _, want := range []string{
		"node-0: instance holds the key", "node-1: problem: the instance expects the master key 0100000000000000",
		"node-2: instance holds the key",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in\n%s", want, out)
		}
	}
}

// A node that has not started yet is no problem. Everything else is shown, once, also if the text of the error contains
// another port in every round.
func TestRescueShowsErrors(t *testing.T) {
	cl, _ := newFake()
	r, out := newRescuer(cl, 0)
	port := 40000
	broken := func() error {
		port++
		return &net.OpError{
			Op: "read", Net: "tcp", Source: &net.TCPAddr{IP: net.ParseIP("192.0.2.50"), Port: port},
			Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.12"), Port: 4051}, Err: errors.New("connection reset by peer"),
		}
	}
	r.client = &failing{Client: r.client, errs: map[string]func() error{
		"192.0.2.10": func() error { return x509.HostnameError{Certificate: &x509.Certificate{}, Host: "keys.example.onion"} },
		"192.0.2.11": func() error { return &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded} },
		"192.0.2.12": broken,
	}}
	for range 3 {
		if holding, err := r.round(t.Context()); err != nil || holding != 0 {
			t.Fatalf("got %d, %v", holding, err)
		}
	}
	var got []string
	for line := range strings.Lines(out.String()) {
		_, text, _ := strings.Cut(strings.TrimSpace(line), "  ")
		got = append(got, text)
	}
	want := []string{
		"node-0: instance: x509: certificate is not valid for any names, but wanted to match keys.example.onion",
		"node-1: waiting", "node-2: instance: read: connection reset by peer",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}

type failing struct {
	control.Client
	errs map[string]func() error // by address
}

func (f *failing) Status(_ context.Context, a netip.AddrPort) (control.Status, error) {
	return control.Status{}, f.errs[a.Addr().String()]()
}

func TestProgress(t *testing.T) {
	out := new(strings.Builder)
	p := &progress{out: out, shown: map[string]string{}}
	record := func(op observe.Operation, result observe.Result, reason observe.Reason, node string, err error) {
		p.Record(observe.Event{Operation: op, Result: result, Reason: reason, Node: node, Source: netip.MustParseAddr("192.0.2.77"), Err: err})
	}
	p.noInstance("node-1")
	record(observe.OpUnseal, observe.ResultFailed, "", "node-1", errors.New("connection lost"))
	record(observe.OpSeal, observe.ResultOK, "", "node-1", nil)
	record(observe.OpUnseal, observe.ResultOK, "", "node-1", nil)
	record(observe.OpUnseal, observe.ResultOK, "", "node-1", nil) // nothing new
	p.noInstance("node-1")                                        // the node is still starting
	p.show("node-1", instanceHolds)
	p.noInstance("node-1") // the node reboots
	record(observe.OpConnection, observe.ResultRefused, observe.ReasonAddress, "", nil)
	record(observe.OpConnection, observe.ResultRefused, observe.ReasonLimit, "node-2", nil)

	var got []string
	for line := range strings.Lines(out.String()) {
		_, text, _ := strings.Cut(strings.TrimSpace(line), "  ") // after the time
		got = append(got, text)
	}
	want := []string{
		"node-1: waiting", "node-1: unseal failed: connection lost", "node-1: sealed", "node-1: released", "node-1: instance holds the key",
		"node-1: waiting", "192.0.2.77: connection refused, the address is not in cluster.json",
		"node-2: connection refused, too many connections",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}
