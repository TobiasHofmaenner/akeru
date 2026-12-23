package main

import (
	"context"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/state"
)

// releaseDelay is longer than the calls last that transport a key.
const releaseDelay = 10 * time.Second

// releaseMemory returns unused memory to the system a moment after the key has arrived or was withdrawn. The buffers of
// net/http and crypto/tls contain copies of a key that they have transported, and nobody can overwrite those. The Go
// runtime would keep them until it needs the memory, the system clears it.
//
// It is no guarantee: a page that also contains something in use stays as it is.
func releaseMemory(ctx context.Context, m *state.Machine) {
	_, changed := m.Held()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
		_, changed = m.Held() // before the pause, so that a change in it counts too
		select {
		case <-ctx.Done():
			return
		case <-time.After(releaseDelay):
		}
		runtime.GC() // buffers for reuse survive one collection, and FreeOSMemory begins with the second one
		debug.FreeOSMemory()
	}
}
