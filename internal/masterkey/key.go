// Package masterkey holds everything that touches the bytes of the master key: its type, its text form, the public key
// ID, the keys of the nodes, reading it from an operator, lending it to the code that uses it, and the protection of the
// process memory.
package masterkey

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime"
)

// Size is the length of a master key in bytes.
const Size = 32

const (
	redacted     = "[redacted master key]"
	keyIDMessage = "akeru/v1/key-id"
)

// Key is a master key. The zero value holds no key.
//
// A Key refers to its bytes: copies of a Key share them, and Wipe on one copy overwrites them for all.
//
// The second pointer prevents a leak. fmt does not call the methods of a value in an unexported field. For a struct that
// contains a Key there, it would print the bytes of an array, and with a verb like %s even the array behind a pointer. It
// does not follow two pointers and prints an address.
type Key struct {
	b **[Size]byte
}

func newKey() Key {
	b := new([Size]byte)
	return Key{&b}
}

// Generate creates a new random master key.
func Generate() Key {
	k := newKey()
	rand.Read(k.Bytes()) // never fails, the runtime ends the process instead
	return k
}

// New moves a key out of a buffer. The buffer is always overwritten, also if New returns an error.
func New(raw []byte) (Key, error) {
	defer Wipe(raw)
	if len(raw) != Size {
		return Key{}, fmt.Errorf("a master key has %d bytes, not %d", Size, len(raw))
	}
	k := newKey()
	copy(k.Bytes(), raw)
	if k.Empty() {
		return Key{}, errors.New("a master key cannot consist of zeros only")
	}
	return k, nil
}

// Empty reports whether k holds no key, or one that has been overwritten.
func (k Key) Empty() bool {
	return k.b == nil || **k.b == [Size]byte{}
}

// Bytes returns the bytes of the key itself, not a copy. The caller must not change or keep them.
func (k Key) Bytes() []byte {
	if k.b == nil {
		return nil
	}
	return (*k.b)[:]
}

// Wipe overwrites the key.
func (k Key) Wipe() {
	Wipe(k.Bytes())
}

// ID returns the public identifier of the key.
func (k Key) ID() ID {
	h := hmac.New(sha256.New, k.Bytes())
	h.Write([]byte(keyIDMessage))
	return ID(h.Sum(nil)[:len(ID{})])
}

// The methods below replace every representation that could end in a log or an error message.

func (Key) String() string               { return redacted }
func (Key) GoString() string             { return redacted }
func (Key) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, redacted) }
func (Key) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (Key) LogValue() slog.Value         { return slog.StringValue(redacted) }

// Wipe overwrites a buffer that contained key material. It is not inlined, so that the compiler cannot remove the write
// because nothing reads the buffer afterwards.
//
//go:noinline
func Wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// ID identifies a master key without revealing anything about it. Its text form is 16 hexadecimal digits.
type ID [8]byte

// String returns the text form in lower case.
func (id ID) String() string {
	return hex.EncodeToString(id[:])
}

// MarshalText returns the text form in lower case.
func (id ID) MarshalText() ([]byte, error) {
	return []byte(id.String()), nil
}

// UnmarshalText reads the text form.
func (id *ID) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != len(id) {
		return fmt.Errorf("a key ID has %d hexadecimal digits", 2*len(id))
	}
	copy(id[:], b)
	return nil
}
