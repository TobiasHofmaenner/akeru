package masterkey

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"uuid"
)

var (
	// ErrNoKey means that no key is held.
	ErrNoKey = errors.New("no master key is held")
	// ErrKeyID means that a key is not the one that the configuration names.
	ErrKeyID = errors.New("wrong master key")
	// ErrUnknownNode means that the slot was created without this node.
	ErrUnknownNode = errors.New("no key was derived for this node")
)

// Slot holds one master key, or none, and lends it to the code that needs it. A key that is taken out of the slot is not
// in use any more when Clear returns.
//
// The slot derives the keys of all nodes once, when the master key arrives, and overwrites them together with it. The
// standard library leaves copies of its input behind that nobody can overwrite. If every request of a node used the master
// key, their number would grow with the requests.
type Slot struct {
	accepted ID
	nodes    []uuid.UUID

	mu       sync.RWMutex // read: the key is in use, write: the key changes
	key      Key
	nodeKeys map[uuid.UUID]NodeKey // empty without a key
	changed  chan struct{}
}

// NewSlot returns an empty slot that accepts only the key with the given ID. It lends node keys for the given nodes.
func NewSlot(accepted ID, nodes ...uuid.UUID) *Slot {
	return &Slot{accepted: accepted, nodes: nodes, changed: make(chan struct{})}
}

// Use calls f with the key and returns its error, or returns ErrNoKey without calling f. Clear waits until f has
// returned, so f must be short, must not keep the key or its bytes, and must not call other methods of the slot.
func (s *Slot) Use(f func(Key) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.key.Empty() {
		return ErrNoKey
	}
	return f(s.key)
}

// UseNode is like Use, but lends only the key of one node.
func (s *Slot) UseNode(node uuid.UUID, f func(NodeKey) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.key.Empty() {
		return ErrNoKey
	}
	k, ok := s.nodeKeys[node]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownNode, node)
	}
	return f(k)
}

// Held reports whether a key is held. The channel is closed when that changes.
func (s *Slot) Held() (held bool, changed <-chan struct{}) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.key.Empty(), s.changed
}

// Put moves key into the slot. It returns ErrKeyID if it is not the accepted key. A key that is refused, or already held,
// is overwritten.
func (s *Slot) Put(key Key) error {
	if key.Empty() {
		return ErrNoKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if subtle.ConstantTimeCompare(s.key.Bytes(), key.Bytes()) == 1 {
		key.Wipe() // a repeated command, no reason to calculate anything from the key again
		return nil
	}
	if id := key.ID(); id != s.accepted {
		key.Wipe()
		return fmt.Errorf("%w: its key ID is %s, expected is %s", ErrKeyID, id, s.accepted)
	}
	nodeKeys := make(map[uuid.UUID]NodeKey, len(s.nodes))
	for _, node := range s.nodes {
		k, err := newNodeKey(key, s.accepted, node)
		if err != nil {
			key.Wipe()
			wipeAll(nodeKeys)
			return err
		}
		nodeKeys[node] = k
	}
	s.clear()
	s.key, s.nodeKeys = key, nodeKeys
	s.signal()
	return nil
}

// Clear waits until nobody uses the key and overwrites it, together with the keys of the nodes. New calls of Use fail from
// the moment Clear is waiting.
func (s *Slot) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key.Empty() {
		return
	}
	s.clear()
	s.signal()
}

// clear needs s.mu.
func (s *Slot) clear() {
	s.key.Wipe()
	wipeAll(s.nodeKeys)
	s.key, s.nodeKeys = Key{}, nil
}

func wipeAll(keys map[uuid.UUID]NodeKey) {
	for _, k := range keys {
		k.Wipe()
	}
}

func (s *Slot) signal() {
	close(s.changed)
	s.changed = make(chan struct{})
}
