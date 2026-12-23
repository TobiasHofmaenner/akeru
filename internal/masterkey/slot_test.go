package masterkey

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"uuid"
)

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func clone(k Key) Key {
	c, err := New(append([]byte(nil), k.Bytes()...))
	if err != nil {
		panic(err)
	}
	return c
}

func TestSlot(t *testing.T) {
	k := Generate()
	s := NewSlot(k.ID())

	held, changed := s.Held()
	if held {
		t.Error("a new slot holds a key")
	}
	if err := s.Use(func(Key) error { t.Error("f was called without a key"); return nil }); !errors.Is(err, ErrNoKey) {
		t.Errorf("Use without a key: %v", err)
	}
	s.Clear()
	if isClosed(changed) {
		t.Error("Clear of an empty slot is no change")
	}

	other := Generate()
	if err := s.Put(other); !errors.Is(err, ErrKeyID) || !other.Empty() {
		t.Errorf("wrong key: %v, overwritten %v", err, other.Empty())
	}
	if err := s.Put(Key{}); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: %v", err)
	}
	if isClosed(changed) {
		t.Error("a refused key is no change")
	}

	if err := s.Put(k); err != nil {
		t.Fatal(err)
	}
	if !isClosed(changed) {
		t.Error("Put was not signalled")
	}
	held, changed = s.Held()
	if !held {
		t.Error("the key is not held")
	}
	again := clone(k)
	if err := s.Put(again); err != nil || !again.Empty() || k.Empty() {
		t.Errorf("same key again: %v, second copy overwritten %v, first copy overwritten %v", err, again.Empty(), k.Empty())
	}
	if isClosed(changed) {
		t.Error("the same key again is no change")
	}

	failure := errors.New("failure")
	if err := s.Use(func(got Key) error {
		if got.ID() != k.ID() {
			t.Error("Use lends another key")
		}
		return failure
	}); !errors.Is(err, failure) {
		t.Errorf("Use returned %v", err)
	}

	s.Clear()
	if !k.Empty() || !isClosed(changed) {
		t.Errorf("after Clear: overwritten %v, signalled %v", k.Empty(), isClosed(changed))
	}
	if held, _ := s.Held(); held {
		t.Error("the key is still held after Clear")
	}
}

// The keys of the nodes come and go with the master key.
func TestSlotNodeKeys(t *testing.T) {
	k, node, other := Generate(), uuid.New(), uuid.New()
	id, copied := k.ID(), clone(k)
	s := NewSlot(id, node, other)
	never := func(NodeKey) error { t.Error("f was called without a key"); return nil }
	if err := s.UseNode(node, never); !errors.Is(err, ErrNoKey) {
		t.Errorf("without a key: %v", err)
	}
	if err := s.Put(k); err != nil {
		t.Fatal(err)
	}
	if err := s.UseNode(uuid.New(), never); !errors.Is(err, ErrUnknownNode) {
		t.Errorf("unknown node: %v", err)
	}

	lent := func(node uuid.UUID) (got NodeKey) {
		if err := s.UseNode(node, func(k NodeKey) error { got = k; return nil }); err != nil {
			t.Fatal(err)
		}
		return got
	}
	first, second := lent(node), lent(other)
	if first.Node != node || first.ID != id || len(first.Bytes()) != Size || string(first.Bytes()) == string(second.Bytes()) {
		t.Error("the keys are not those of the nodes")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		text := fmt.Sprintf(verb, first)
		if strings.Contains(text, fmt.Sprintf("%x", first.Bytes()[:4])) || strings.Contains(text, string(first.Bytes()[:4])) ||
			strings.Contains(text, strings.Trim(fmt.Sprintf("%d", first.Bytes()[:4]), "[]")) {
			t.Errorf("%s prints the key", verb)
		}
	}
	// The same key again must not replace the keys that are in use.
	if err := s.Put(copied); err != nil || first.Empty() || string(lent(node).Bytes()) != string(first.Bytes()) {
		t.Errorf("the keys changed: %v", err)
	}

	s.Clear()
	if !first.Empty() || !second.Empty() || len(s.nodeKeys) != 0 {
		t.Error("the keys of the nodes are not overwritten")
	}
	if err := s.UseNode(node, never); !errors.Is(err, ErrNoKey) {
		t.Errorf("after Clear: %v", err)
	}
}

func TestSlotClearWaitsForUse(t *testing.T) {
	k := Generate()
	s := NewSlot(k.ID())
	if err := s.Put(k); err != nil {
		t.Fatal(err)
	}
	inUse, finish, cleared := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go s.Use(func(k Key) error {
		close(inUse)
		<-finish
		if k.Empty() {
			t.Error("the key was overwritten while it was in use")
		}
		return nil
	})
	<-inUse
	go func() {
		s.Clear()
		close(cleared)
	}()
	for s.mu.TryRLock() { // succeeds until Clear is waiting
		s.mu.RUnlock()
		runtime.Gosched()
	}
	if isClosed(cleared) {
		t.Error("Clear returned while the key was in use")
	}
	late := make(chan error)
	go func() { late <- s.Use(func(Key) error { return nil }) }()
	close(finish)
	<-cleared
	if !k.Empty() {
		t.Error("the key was not overwritten")
	}
	if err := <-late; !errors.Is(err, ErrNoKey) {
		t.Errorf("Use after the start of Clear: %v", err)
	}
}

func TestSlotConcurrently(t *testing.T) {
	k := Generate()
	id := k.ID()
	s := NewSlot(id)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				err := s.Use(func(k Key) error {
					if k.ID() != id {
						t.Error("Use lends a key that is not complete")
					}
					return nil
				})
				if err != nil && !errors.Is(err, ErrNoKey) {
					t.Error(err)
				}
				s.Held()
			}
		})
	}
	for range 200 {
		if err := s.Put(clone(k)); err != nil {
			t.Error(err)
		}
		s.Clear()
	}
	wg.Wait()
}
