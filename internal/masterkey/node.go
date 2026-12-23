package masterkey

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"uuid"
)

const nodeKeyInfo = "akeru/v1/node/"

// NodeKey is the key of one node. A Slot derives it from the master key and the UUID of the node.
type NodeKey struct {
	Node uuid.UUID
	ID   ID // of the master key
	key  Key
}

// newNodeKey needs the ID of k, because calculating it leaves copies of the master key in memory.
func newNodeKey(k Key, id ID, node uuid.UUID) (NodeKey, error) {
	raw, err := hkdf.Key(sha256.New, k.Bytes(), nil, nodeKeyInfo+node.String(), Size)
	if err != nil {
		return NodeKey{}, fmt.Errorf("derive a node key: %w", err)
	}
	key, err := New(raw)
	if err != nil {
		return NodeKey{}, fmt.Errorf("derive a node key: %w", err)
	}
	return NodeKey{Node: node, ID: id, key: key}, nil
}

// Empty reports whether k holds no key, or one that has been overwritten.
func (k NodeKey) Empty() bool { return k.key.Empty() }

// Bytes returns the bytes of the key itself, not a copy. The caller must not change or keep them.
func (k NodeKey) Bytes() []byte { return k.key.Bytes() }

// Wipe overwrites the key.
func (k NodeKey) Wipe() { k.key.Wipe() }
