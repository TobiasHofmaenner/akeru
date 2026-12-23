// Package observe turns what happens in an instance into audit events and metrics, and answers health checks.
package observe

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/state"
)

// Recorder takes the events of the other packages. Record may be called concurrently and must not block. It must not be
// called while the caller uses the key, because the recorder may ask the state machine for its pair.
type Recorder interface {
	Record(Event)
}

// Event is one entry of the audit log. It never contains key material.
type Event struct {
	Operation   Operation
	Result      Result
	Reason      Reason     // only for OpConnection
	Node        string     // name in the inventory, empty if the address is not listed
	Source      netip.Addr // the other side: requester, client or peer
	Fingerprint string     // of the certificate of the other side, empty if it has none
	Err         error      // why the result is not ResultOK, only for the log
}

// Operation says what happened. The set is fixed, because it becomes a label of metrics.
type Operation string

// The operations. OpLock is a lock command as well as a lock that was learned from a peer.
const (
	OpSeal        Operation = "seal"
	OpUnseal      Operation = "unseal"
	OpKeySent     Operation = "key-sent"
	OpKeyReceived Operation = "key-received"
	OpUnlock      Operation = "unlock"
	OpLock        Operation = "lock"
	OpStatus      Operation = "status"     // recorded only if refused
	OpConnection  Operation = "connection" // recorded only if refused
)

// Result is the outcome of an operation.
type Result string

// The results. A refusal is a decision of this instance, a failure is an error on the way.
const (
	ResultOK      Result = "ok"
	ResultRefused Result = "refused"
	ResultFailed  Result = "failed"
)

// Reason says why a connection was closed before any request.
type Reason string

// The reasons.
const (
	ReasonAddress     Reason = "address"     // not in the inventory
	ReasonLimit       Reason = "limit"       // too many connections from this address
	ReasonHandshake   Reason = "handshake"   // no TLS connection was established
	ReasonCertificate Reason = "certificate" // the client certificate is not accepted
)

// Sources are read at every scrape, health check and event.
type Sources struct {
	Snapshot func() state.Snapshot
	Peers    func() map[string]int       // number of peers by state, including "unreachable"
	Expiry   func() map[string]time.Time // end of validity by file name
	Dropped  func() uint64               // lines of the log that could not be written
}

// Observer is the Recorder of an instance.
type Observer struct {
	log        *slog.Logger
	now        func() time.Time
	version    string
	configHash string
	src        Sources

	mu      sync.Mutex
	events  events
	repeats repeats
}

var _ Recorder = (*Observer)(nil)

// New returns an observer that writes audit events to log. Every event gets the time and the pair of the instance.
// version and configHash are the labels of akeru_build_info.
func New(log *slog.Logger, now func() time.Time, version, configHash string, src Sources) *Observer {
	return &Observer{
		log: log, now: now, version: version, configHash: configHash, src: src, events: newEvents(), repeats: newRepeats(),
	}
}

// Record implements Recorder. It leaves out the line about a refusal or a failure that repeats an earlier one, see Flush.
func (o *Observer) Record(e Event) {
	o.mu.Lock()
	o.events.count(e, o.now())
	repeated := o.repeats.add(e)
	o.mu.Unlock()
	if repeated {
		return
	}
	var more []slog.Attr
	if e.Err != nil {
		more = append(more, slog.String("error", Text(e.Err)))
	}
	o.write(e, more...)
}

// Flush writes how many lines were left out since the last call. The next refusal or failure of each kind is written again.
// It has to be called regularly, and at the end.
func (o *Observer) Flush() {
	o.mu.Lock()
	omitted := o.repeats.omitted
	o.repeats = newRepeats()
	o.mu.Unlock()
	for s, n := range omitted {
		if n > 0 {
			e := Event{Operation: s.operation, Result: s.result, Reason: s.reason, Node: s.node, Source: s.source}
			o.write(e, slog.Uint64("omitted", n))
		}
	}
}

func (o *Observer) write(e Event, more ...slog.Attr) {
	pair := o.src.Snapshot().Pair
	level := slog.LevelInfo
	if e.Result != ResultOK {
		level = slog.LevelWarn
	}
	r := slog.NewRecord(o.now(), level, "audit", 0)
	r.AddAttrs(
		slog.String("operation", string(e.Operation)),
		slog.String("result", string(e.Result)),
		slog.String("node", e.Node),
		slog.Any("source", e.Source.Unmap()),
		slog.String("fingerprint", e.Fingerprint),
		slog.Group("pair", slog.Int64("epoch", pair.Epoch), slog.Bool("locked", pair.Locked)),
	)
	if e.Reason != "" {
		r.AddAttrs(slog.String("reason", string(e.Reason)))
	}
	r.AddAttrs(more...)
	// The handler is called directly, for the time of the injected clock, and because the level of the log must not hide
	// audit events. The metrics count the lines that cannot be written.
	_ = o.log.Handler().Handle(context.Background(), r)
}

// Limits of the metrics port. Everyone on the network can reach it, and no answer takes long.
const (
	readTimeout    = 5 * time.Second // headers and body
	writeTimeout   = 5 * time.Second
	idleTimeout    = 30 * time.Second
	maxHeaderBytes = 4 << 10
)

// Serve answers /metrics, /livez and /readyz on l until ctx ends, which is not an error, or the listener fails. It closes
// l.
func (o *Observer) Serve(ctx context.Context, l net.Listener) error {
	srv := &http.Server{
		Handler:        o.handler(),
		ReadTimeout:    readTimeout,
		WriteTimeout:   writeTimeout,
		IdleTimeout:    idleTimeout,
		MaxHeaderBytes: maxHeaderBytes,
		ErrorLog:       slog.NewLogLogger(o.log.Handler(), slog.LevelWarn),
	}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.Serve(l); ctx.Err() == nil {
		return fmt.Errorf("serve metrics and health: %w", err)
	}
	return nil
}

func (o *Observer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write(o.metrics())
	})
	// This check looks at nothing else on purpose: if it fails, the instance is restarted and loses its key.
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		s := o.src.Snapshot().State
		if s != state.Holding && s != state.Locked {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = fmt.Fprintln(w, s)
	})
	return mux
}
