// Package seal encrypts and decrypts the volume passphrases of nodes. Every node has its own key, which masterkey.Slot
// derives from the master key and the UUID of the node.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"

	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
)

const (
	// PassphraseSize is the length of a volume passphrase in bytes.
	PassphraseSize = 32
	// BlobSize is the length of a sealed blob in bytes.
	BlobSize = headerSize + nonceSize + PassphraseSize + tagSize

	version     = 0x01
	versionSize = 1
	headerSize  = versionSize + len(masterkey.ID{})
	nonceSize   = 12
	tagSize     = 16
)

// The reasons for a refusal. Each lies in the request itself, so every other instance would answer the same.
var (
	ErrPassphraseSize = errors.New("wrong passphrase size")
	ErrBlobSize       = errors.New("wrong blob size")
	ErrVersion        = errors.New("unknown blob version")
	ErrKeyID          = errors.New("the blob was sealed with another master key")
	ErrDecrypt        = errors.New("the blob does not belong to this node or was changed")
)

// Seal encrypts a volume passphrase for the node of the key. It returns masterkey.ErrNoKey if key is empty.
func Seal(key masterkey.NodeKey, passphrase []byte) ([]byte, error) {
	if len(passphrase) != PassphraseSize {
		return nil, fmt.Errorf("%w: %d bytes instead of %d", ErrPassphraseSize, len(passphrase), PassphraseSize)
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	blob := make([]byte, 0, BlobSize)
	blob = append(blob, version)
	blob = append(blob, key.ID[:]...)
	return aead.Seal(blob, nil, passphrase, associatedData(blob, key)), nil
}

// Unseal decrypts a blob that Seal has created with the same key. It returns masterkey.ErrNoKey if key is empty. The caller
// overwrites the passphrase after use.
func Unseal(key masterkey.NodeKey, blob []byte) ([]byte, error) {
	if len(blob) != BlobSize {
		return nil, fmt.Errorf("%w: %d bytes instead of %d", ErrBlobSize, len(blob), BlobSize)
	}
	if blob[0] != version {
		return nil, fmt.Errorf("%w: %d", ErrVersion, blob[0])
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	header, sealed := blob[:headerSize], blob[headerSize:]
	if got := masterkey.ID(header[versionSize:]); got != key.ID {
		return nil, fmt.Errorf("%w: its key ID is %s, held is %s", ErrKeyID, got, key.ID)
	}
	passphrase, err := aead.Open(nil, nil, sealed, associatedData(header, key))
	if err != nil {
		return nil, ErrDecrypt
	}
	return passphrase, nil
}

// newAEAD returns the cipher of a node. It creates the random nonce itself and stores it in front of the ciphertext. An
// empty key is refused. A key that was overwritten too early would otherwise work like a key that everyone knows.
func newAEAD(key masterkey.NodeKey) (cipher.AEAD, error) {
	if key.Empty() {
		return nil, masterkey.ErrNoKey
	}
	block, err := aes.NewCipher(key.Bytes())
	if err != nil {
		return nil, fmt.Errorf("create the cipher: %w", err)
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func associatedData(header []byte, key masterkey.NodeKey) []byte {
	return append(header[:len(header):len(header)], key.Node.String()...)
}
