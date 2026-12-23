package observe

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/state"
)

// samples holds the values of one metric by its labels, in the form that labels returns.
type samples map[string]float64

// events are the metrics that follow from recorded events. All others are read from the sources at every scrape.
type events struct {
	requests   samples
	rejected   samples
	transfers  samples
	lastUnseal samples
}

// newEvents starts the counters whose labels are known in advance at 0. Prometheus sees an increase only between two
// values, so the first event of a counter that did not exist before would not raise an alert.
func newEvents() events {
	e := events{requests: samples{}, rejected: samples{}, transfers: samples{}, lastUnseal: samples{}}
	for _, r := range []Reason{ReasonAddress, ReasonLimit, ReasonHandshake, ReasonCertificate} {
		e.rejected[labels("reason", string(r))] = 0
	}
	for _, d := range []string{"sent", "received"} {
		for _, r := range []Result{ResultOK, ResultRefused, ResultFailed} {
			e.transfers[labels("direction", d, "result", string(r))] = 0
		}
	}
	return e
}

// count uses only values from fixed sets and names from the inventory as labels. An address that is not listed has no
// name, so that nobody can create new series from the network.
func (ev events) count(e Event, now time.Time) {
	switch e.Operation {
	case OpConnection:
		ev.rejected[labels("reason", string(e.Reason))]++
	case OpKeySent:
		ev.transfers[labels("direction", "sent", "result", string(e.Result))]++
	case OpKeyReceived:
		ev.transfers[labels("direction", "received", "result", string(e.Result))]++
	default:
		ev.requests[labels("node", e.Node, "operation", string(e.Operation), "result", string(e.Result))]++
	}
	if e.Operation == OpUnseal && e.Result == ResultOK {
		ev.lastUnseal[labels("node", e.Node)] = seconds(now.UnixMilli())
	}
}

// metrics returns all metrics in the Prometheus text format, version 0.0.4.
func (o *Observer) metrics() []byte {
	// The sources have locks of their own and are read before the one of the observer is taken.
	snapshot := o.src.Snapshot()
	states := samples{}
	for _, s := range []state.State{state.Empty, state.Holding, state.Locked} {
		states[labels("state", string(s))] = 0
	}
	states[labels("state", string(snapshot.State))] = 1

	peers := samples{}
	for s, n := range o.src.Peers() {
		peers[labels("state", s)] = float64(n)
	}
	expiry := samples{}
	for name, t := range o.src.Expiry() {
		expiry[labels("name", name)] = seconds(t.UnixMilli())
	}
	build := samples{labels("version", o.version, "config", o.configHash): 1}

	var b bytes.Buffer
	write(&b, "akeru_state", "gauge", "1 for the current state of the instance, 0 for the others.", states)
	write(&b, "akeru_epoch_seconds", "gauge", "Time of the last decision (unlock or lock) that the instance knows, 0 if none.",
		samples{"": seconds(snapshot.Pair.Epoch)})
	write(&b, "akeru_peers", "gauge", "Other instances by the state they reported in the last poll.", peers)
	write(&b, "akeru_certificate_expiry_timestamp_seconds", "gauge", "End of validity of the first certificate in a file to expire.", expiry)
	write(&b, "akeru_build_info", "gauge", "Version of the program and SHA-256 of cluster.json, always 1.", build)
	write(&b, "akeru_log_lines_dropped_total", "counter", "Lines of the log that are lost because they could not be written in time.",
		samples{"": float64(o.src.Dropped())})

	o.mu.Lock()
	defer o.mu.Unlock()
	write(&b, "akeru_requests_total", "counter", "Requests by result. The node is empty if the address is not in the inventory.", o.events.requests)
	write(&b, "akeru_rejected_connections_total", "counter", "Connections that were closed before any request.", o.events.rejected)
	write(&b, "akeru_last_unseal_timestamp_seconds", "gauge", "Last time this instance released a volume passphrase to a node.", o.events.lastUnseal)
	write(&b, "akeru_key_transfers_total", "counter", "Copies of the master key between instances.", o.events.transfers)
	return b.Bytes()
}

// write adds one metric, in a stable order.
func write(b *bytes.Buffer, name, kind, help string, s samples) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	for _, l := range slices.Sorted(maps.Keys(s)) {
		fmt.Fprintf(b, "%s%s %s\n", name, l, strconv.FormatFloat(s[l], 'f', -1, 64))
	}
}

var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// labels returns pairs of name and value as they appear after the name of a metric.
func labels(pairs ...string) string {
	var parts []string
	for p := range slices.Chunk(pairs, 2) {
		parts = append(parts, p[0]+`="`+escaper.Replace(p[1])+`"`)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func seconds(milliseconds int64) float64 {
	return float64(milliseconds) / 1000
}
