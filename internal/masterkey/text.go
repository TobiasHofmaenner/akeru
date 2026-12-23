package masterkey

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
)

const (
	textPrefix   = "AKERU-KEY-1-"
	checksumSize = 4
	encodedSize  = 58 // base32 characters for 36 bytes
	groupSize    = 4
)

var (
	// ErrFormat means that a text is not the text form of a master key.
	ErrFormat = errors.New("not a master key: the text does not begin with " + textPrefix)
	// ErrMistyped means that a text looks like a master key but contains a mistake.
	ErrMistyped = errors.New("the master key is mistyped")
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Text returns the text form of the key, for an encrypted file or for paper. The caller overwrites it after use.
func (k Key) Text() []byte {
	raw := make([]byte, 0, Size+checksumSize)
	raw = append(raw, k.Bytes()...)
	raw = append(raw, checksum(k.Bytes())...)
	defer Wipe(raw)

	var encoded [encodedSize]byte
	defer Wipe(encoded[:])
	encoding.Encode(encoded[:], raw)

	text := make([]byte, 0, len(textPrefix)+encodedSize+encodedSize/groupSize)
	text = append(text, textPrefix...)
	for i, c := range encoded {
		if i > 0 && i%groupSize == 0 {
			text = append(text, '-')
		}
		text = append(text, c)
	}
	return text
}

// Parse reads the text form of a key, and ignores case, white space and dashes. The input is always overwritten, also if
// Parse returns an error.
//
// It also accepts the 32 bytes themselves, in which an instance hands out the key (8.5 of the design). They have no
// checksum. The caller compares the key ID in any case.
func Parse(text []byte) (Key, error) {
	defer Wipe(text)

	plain := make([]byte, 0, len(text))
	defer func() { Wipe(plain) }()
	for _, c := range text {
		switch {
		case c == '-' || c == ' ' || '\t' <= c && c <= '\r':
			continue
		case 'a' <= c && c <= 'z':
			c -= 'a' - 'A'
		}
		plain = append(plain, c)
	}

	encoded, ok := bytes.CutPrefix(plain, bytes.ReplaceAll([]byte(textPrefix), []byte("-"), nil))
	if !ok {
		if len(text) == Size {
			return New(text)
		}
		return Key{}, ErrFormat
	}
	if len(encoded) != encodedSize {
		return Key{}, fmt.Errorf("%w: %d characters after %s instead of %d", ErrMistyped, len(encoded), textPrefix, encodedSize)
	}

	raw := make([]byte, Size+checksumSize)
	defer Wipe(raw)
	// The error of the decoder is not passed on, because it can quote the input.
	if _, err := encoding.Decode(raw, encoded); err != nil {
		return Key{}, fmt.Errorf("%w: it contains a character other than A to Z and 2 to 7", ErrMistyped)
	}
	if !bytes.Equal(raw[Size:], checksum(raw[:Size])) {
		return Key{}, fmt.Errorf("%w: the checksum does not match", ErrMistyped)
	}
	// The last character carries two unused bits, which the decoder ignores.
	again := make([]byte, encodedSize)
	defer Wipe(again)
	encoding.Encode(again, raw)
	if !bytes.Equal(again, encoded) {
		return Key{}, fmt.Errorf("%w: the last character is wrong", ErrMistyped)
	}
	return New(raw[:Size])
}

func checksum(key []byte) []byte {
	h := sha256.New()
	h.Write([]byte(textPrefix))
	h.Write(key)
	return h.Sum(nil)[:checksumSize]
}
