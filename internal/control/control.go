// Package control contains the control API: status, copying the key, unlock and lock.
package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

// EpochHeader carries the epoch in decimal digits, in the request of unlock and in the answer of key.
const EpochHeader = "Akeru-Epoch"

// Status is the JSON answer to status, unlock and lock, also if unlock is refused with 409 or 422.
type Status struct {
	State      state.State  `json:"state"`
	KeyID      masterkey.ID `json:"keyID"` // the accepted key ID from cluster.json, also while no key is held
	Epoch      int64        `json:"epoch"`
	Locked     bool         `json:"locked"`
	Version    string       `json:"version"`
	ConfigHash string       `json:"configHash"`
}

// Pair returns the pair of the instance.
func (s Status) Pair() state.Pair {
	return state.Pair{Epoch: s.Epoch, Locked: s.Locked}
}

// Errors of a Client for the status codes of the API.
var (
	ErrForbidden  = errors.New("the instance refuses this certificate or address") // 403
	ErrNotHolding = errors.New("the instance holds no key")                        // 409 to key
	ErrKeyID      = errors.New("the instance expects another master key")          // 422
)

// PairError means that an unlock was refused because the instance knows a pair that wins (409).
type PairError struct {
	Status Status
}

func (e *PairError) Error() string {
	return fmt.Sprintf("the instance is %s with epoch %d, which is not older than this unlock", e.Status.State, e.Status.Epoch)
}

// Client talks to the control API of any instance. Every call ends after 2 seconds, or earlier with ctx.
type Client interface {
	Status(ctx context.Context, instance netip.AddrPort) (Status, error)
	// Key copies the master key. The caller owns it and has to overwrite it or hand it over.
	Key(ctx context.Context, instance netip.AddrPort) (key masterkey.Key, epoch int64, err error)
	// Unlock does not change or keep the key.
	Unlock(ctx context.Context, instance netip.AddrPort, epoch int64, key masterkey.Key) (Status, error)
	Lock(ctx context.Context, instance netip.AddrPort) (Status, error)
}

// Limits of the API.
const (
	callTimeout     = 2 * time.Second // a whole call of the client
	keyWriteTimeout = time.Second     // for one key on its way to a peer. A lock waits for it and must still be answered in time
	serverTimeout   = 5 * time.Second // each of: handshake, reading a request, answering it, waiting for the next one
	maxHeaderBytes  = 4 << 10
	maxStatusBytes  = 4 << 10
)

// parseEpoch reads EpochHeader.
func parseEpoch(h http.Header) (int64, error) {
	n, err := strconv.ParseUint(h.Get(EpochHeader), 10, 63) // unsigned, so that only digits are permitted
	epoch := int64(n)
	if err == nil {
		err = checkEpoch(epoch)
	}
	if err != nil {
		return 0, fmt.Errorf("header %s: %w", EpochHeader, err)
	}
	return epoch, nil
}

// checkEpoch refuses what no instance accepts. It does not compare with the clock, which can be wrong when a node starts.
func checkEpoch(epoch int64) error {
	if epoch < 0 || epoch > state.MaxEpoch {
		return fmt.Errorf("the epoch %d is not between 0 and %d", epoch, state.MaxEpoch)
	}
	return nil
}

// readKey reads the body of a request or an answer that must contain a master key and nothing else.
func readKey(body io.Reader, contentLength int64) (masterkey.Key, error) {
	if contentLength != masterkey.Size {
		return masterkey.Key{}, fmt.Errorf("the body must have exactly %d bytes", masterkey.Size)
	}
	raw := make([]byte, masterkey.Size)
	if _, err := io.ReadFull(body, raw); err != nil {
		masterkey.Wipe(raw)
		return masterkey.Key{}, fmt.Errorf("read the master key: %w", err)
	}
	return masterkey.New(raw)
}
