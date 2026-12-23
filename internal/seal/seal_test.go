package seal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"uuid"

	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
)

// vector is one entry of testdata/vectors.json. The file was computed from the formulas in the design with another
// implementation (Python), not with this package.
type vector struct {
	Key, UUID, NodeKey, Passphrase, Blob string
}

func vectors(t testing.TB) []vector {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v []vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v) == 0 {
		t.Fatal("no vectors")
	}
	return v
}

func fromHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newKey(t testing.TB, raw []byte) masterkey.Key {
	t.Helper()
	k, err := masterkey.New(bytes.Clone(raw))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// newNodeKey returns the key that a slot derives.
func newNodeKey(t testing.TB, key masterkey.Key, node uuid.UUID) (k masterkey.NodeKey) {
	t.Helper()
	slot := masterkey.NewSlot(key.ID(), node)
	if err := slot.Put(key); err != nil {
		t.Fatal(err)
	}
	if err := slot.UseNode(node, func(got masterkey.NodeKey) error { k = got; return nil }); err != nil {
		t.Fatal(err)
	}
	return k
}

func randomNodeKey(t testing.TB) masterkey.NodeKey {
	t.Helper()
	return newNodeKey(t, masterkey.Generate(), uuid.New())
}

func TestKnownAnswers(t *testing.T) {
	for _, v := range vectors(t) {
		key := newNodeKey(t, newKey(t, fromHex(t, v.Key)), uuid.MustParse(v.UUID))
		if got := hex.EncodeToString(key.Bytes()); got != v.NodeKey {
			t.Errorf("node key %s, want %s", got, v.NodeKey)
		}
		if p, err := Unseal(key, fromHex(t, v.Blob)); err != nil || hex.EncodeToString(p) != v.Passphrase {
			t.Errorf("passphrase %x, %v, want %s", p, err, v.Passphrase)
		}
		// The nonce is random, so only the header of a new blob can be compared.
		blob, err := Seal(key, fromHex(t, v.Passphrase))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := blob[:headerSize], fromHex(t, v.Blob)[:headerSize]; !bytes.Equal(got, want) {
			t.Errorf("header %x, want %x", got, want)
		}
	}
}

func TestSeal(t *testing.T) {
	key := randomNodeKey(t)
	passphrase := bytes.Repeat([]byte{9}, PassphraseSize)
	first, err := Seal(key, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Seal(key, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != BlobSize || BlobSize != 69 {
		t.Errorf("the blob has %d bytes", len(first))
	}
	if bytes.Equal(first[headerSize:headerSize+nonceSize], second[headerSize:headerSize+nonceSize]) {
		t.Error("two blobs have the same nonce")
	}
	got, err := Unseal(key, first)
	if err != nil || !bytes.Equal(got, passphrase) {
		t.Errorf("got %x, %v", got, err)
	}
}

func TestSealRefuses(t *testing.T) {
	overwritten := randomNodeKey(t)
	overwritten.Wipe()
	for _, tt := range []struct {
		name string
		key  masterkey.NodeKey
		size int
		want error
	}{
		{"nothing", randomNodeKey(t), 0, ErrPassphraseSize},
		{"too short", randomNodeKey(t), PassphraseSize - 1, ErrPassphraseSize},
		{"too long", randomNodeKey(t), PassphraseSize + 1, ErrPassphraseSize},
		{"no key", masterkey.NodeKey{}, PassphraseSize, masterkey.ErrNoKey},
		{"overwritten key", overwritten, PassphraseSize, masterkey.ErrNoKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			blob, err := Seal(tt.key, make([]byte, tt.size))
			if !errors.Is(err, tt.want) || blob != nil {
				t.Errorf("got %x, %v, want %v", blob, err, tt.want)
			}
		})
	}
}

func TestUnsealRefuses(t *testing.T) {
	master, node := masterkey.Generate(), uuid.New()
	raw := bytes.Clone(master.Bytes())
	key := newNodeKey(t, master, node)
	valid, err := Seal(key, make([]byte, PassphraseSize))
	if err != nil {
		t.Fatal(err)
	}
	overwritten := newNodeKey(t, newKey(t, raw), node)
	overwritten.Wipe()
	flip := func(i int) []byte {
		b := bytes.Clone(valid)
		b[i] ^= 1
		return b
	}
	for _, tt := range []struct {
		name string
		key  masterkey.NodeKey
		blob []byte
		want error
	}{
		{"nothing", key, nil, ErrBlobSize},
		{"too short", key, valid[:BlobSize-1], ErrBlobSize},
		{"too long", key, append(bytes.Clone(valid), 0), ErrBlobSize},
		{"other version", key, flip(0), ErrVersion},
		{"other key ID", key, flip(versionSize), ErrKeyID},
		{"other key", newNodeKey(t, masterkey.Generate(), node), valid, ErrKeyID},
		{"other node", newNodeKey(t, newKey(t, raw), uuid.New()), valid, ErrDecrypt},
		{"nonce changed", key, flip(headerSize), ErrDecrypt},
		{"ciphertext changed", key, flip(headerSize + nonceSize), ErrDecrypt},
		{"tag changed", key, flip(BlobSize - 1), ErrDecrypt},
		{"no key", masterkey.NodeKey{}, valid, masterkey.ErrNoKey},
		{"overwritten key", overwritten, valid, masterkey.ErrNoKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			passphrase, err := Unseal(tt.key, tt.blob)
			if !errors.Is(err, tt.want) || passphrase != nil {
				t.Errorf("got %x, %v, want %v", passphrase, err, tt.want)
			}
		})
	}
}

func FuzzUnseal(f *testing.F) {
	v := vectors(f)[0]
	key := newNodeKey(f, newKey(f, fromHex(f, v.Key)), uuid.MustParse(v.UUID))
	valid := fromHex(f, v.Blob)
	f.Add(valid)
	f.Add(valid[:headerSize])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, blob []byte) {
		before := bytes.Clone(blob)
		passphrase, err := Unseal(key, blob)
		if !bytes.Equal(blob, before) {
			t.Error("the input was changed")
		}
		if (err == nil) != bytes.Equal(blob, valid) {
			t.Errorf("blob %x: %v", blob, err)
		}
		if err != nil && passphrase != nil {
			t.Error("data was returned together with an error")
		}
	})
}

func FuzzSealRoundTrip(f *testing.F) {
	f.Add(bytes.Repeat([]byte{1}, masterkey.Size), make([]byte, 16), make([]byte, PassphraseSize))
	f.Fuzz(func(t *testing.T, rawKey, id, passphrase []byte) {
		master, err := masterkey.New(rawKey)
		if err != nil || len(id) != len(uuid.UUID{}) || len(passphrase) != PassphraseSize {
			return
		}
		key := newNodeKey(t, master, uuid.UUID(id))
		blob, err := Seal(key, passphrase)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Unseal(key, blob)
		if err != nil || !bytes.Equal(got, passphrase) {
			t.Fatalf("got %x, %v", got, err)
		}
	})
}
