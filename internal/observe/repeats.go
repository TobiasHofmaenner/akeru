package observe

import (
	"net/netip"
	"strings"
)

// Everyone on the network can cause refusals, as often and with as many addresses as they like. The log must stay
// readable, and must not fill the disk of a node. So a line about a refusal or a failure is written once, and then only
// counted until the next Flush. The metrics count everything.

// maxStrangers is the number of addresses outside the inventory that have lines of their own between two flushes. All
// others share one, so that the memory for them is limited too.
const maxStrangers = 128

// subject is what lines about refusals and failures have in common that count as repetitions.
type subject struct {
	operation Operation
	result    Result
	reason    Reason
	node      string
	source    netip.Addr
}

// repeats counts the lines that were left out. It needs the lock of the observer.
type repeats struct {
	omitted   map[subject]uint64 // 0 after the first line
	strangers int
}

func newRepeats() repeats {
	return repeats{omitted: make(map[subject]uint64)}
}

// add reports whether the line about the event is a repetition, and counts it then.
func (r *repeats) add(e Event) bool {
	if e.Result == ResultOK {
		return false // these are decisions and released keys, of which every single one matters
	}
	s := subject{e.Operation, e.Result, e.Reason, e.Node, e.Source.Unmap()}
	if _, known := r.omitted[s]; !known && s.node == "" {
		if r.strangers < maxStrangers {
			r.strangers++
		} else {
			s.source = netip.Addr{}
		}
	}
	if _, known := r.omitted[s]; known {
		r.omitted[s]++
		return true
	}
	r.omitted[s] = 0
	return false
}

const maxText = 300

// Text returns the text of an error, cut to a length that fits into one line. The error of a refused connection can contain
// much of what the other side has sent.
func Text(err error) string {
	text := err.Error()
	if len(text) <= maxText {
		return text
	}
	return strings.ToValidUTF8(text[:maxText], "") + " [cut]"
}
