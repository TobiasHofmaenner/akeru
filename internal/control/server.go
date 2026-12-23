package control

import (
	"bytes"
	"context"
	"crypto/tls"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

type handler struct {
	*http.ServeMux
	machine  *state.Machine
	cfg      *config.Config
	version  string
	identify func(tls.ConnectionState) (pki.Identity, error)
	rec      observe.Recorder
}

// NewHandler returns the API of one instance. identify is the method of pki.Authorizer and is asked for every request.
//
// The handler for the key writes it inside m.Use and flushes it there, with a short write deadline, so that a lock is not
// confirmed while a copy is still on its way.
func NewHandler(m *state.Machine, cfg *config.Config, version string,
	identify func(tls.ConnectionState) (pki.Identity, error), rec observe.Recorder) http.Handler {
	h := &handler{ServeMux: http.NewServeMux(), machine: m, cfg: cfg, version: version, identify: identify, rec: rec}
	h.handle("GET /v1/status", observe.OpStatus, h.status, config.RolePeer, config.RoleAdmin, config.RoleAlarm)
	h.handle("GET /v1/key", observe.OpKeySent, h.key, config.RolePeer)
	h.handle("POST /v1/unlock", observe.OpUnlock, h.unlock, config.RoleAdmin)
	h.handle("POST /v1/lock", observe.OpLock, h.lock, config.RoleAdmin, config.RoleAlarm)
	return h
}

// handle registers a call. Only the given roles reach f. What f returns becomes the audit event.
func (h *handler) handle(pattern string, op observe.Operation,
	f func(http.ResponseWriter, *http.Request) (observe.Result, error), roles ...config.Role) {
	h.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		id, err := h.identify(*r.TLS)
		if err == nil && !slices.Contains(roles, id.Role) {
			err = fmt.Errorf("the role %s does not permit this", id.Role)
		}
		result := observe.ResultRefused
		if err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
		} else {
			result, err = f(w, r)
		}
		if op == observe.OpStatus && result == observe.ResultOK {
			return // every instance asks every few seconds
		}
		h.record(op, result, "", r.RemoteAddr, id, err)
	})
}

func (h *handler) record(op observe.Operation, result observe.Result, reason observe.Reason, remote string, id pki.Identity, err error) {
	source := address(remote)
	node, _ := h.cfg.NodeByAddress(source)
	e := observe.Event{Operation: op, Result: result, Reason: reason, Node: node.Name, Source: source, Err: err}
	if id.Fingerprint != (config.Fingerprint{}) {
		e.Fingerprint = id.Fingerprint.String()
	}
	h.rec.Record(e)
}

// address returns the address in the text form of a TCP address, or the zero value, which belongs to no node.
func address(remote string) netip.Addr {
	a, _ := netip.ParseAddrPort(remote)
	return a.Addr().Unmap()
}

func (h *handler) status(w http.ResponseWriter, _ *http.Request) (observe.Result, error) {
	h.answer(w, http.StatusOK, h.machine.Snapshot())
	return observe.ResultOK, nil
}

func (h *handler) key(w http.ResponseWriter, r *http.Request) (observe.Result, error) {
	if _, ok := h.cfg.NodeByAddress(address(r.RemoteAddr)); !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return observe.ResultRefused, errors.New("the address does not belong to a node")
	}
	// Taken before Use, in which the machine must not be asked. If a newer decision arrives in between and the key is still
	// held, or held again, then that decision permits the copy too, and only the epoch in the answer is the older one.
	pair := h.machine.Snapshot().Pair
	err := h.machine.Use(func(key masterkey.Key) error {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(masterkey.Size))
		w.Header().Set(EpochHeader, strconv.FormatInt(pair.Epoch, 10))
		c := http.NewResponseController(w)
		if err := c.SetWriteDeadline(time.Now().Add(keyWriteTimeout)); err != nil {
			return err
		}
		if _, err := w.Write(key.Bytes()); err != nil {
			return err
		}
		return c.Flush()
	})
	switch {
	case errors.Is(err, masterkey.ErrNoKey):
		// Not a refusal, which would be a reason for an alert: the peer has asked because this instance held the key a moment
		// ago, and a lock was faster.
		http.Error(w, err.Error(), http.StatusConflict)
		return observe.ResultFailed, err
	case err != nil:
		return observe.ResultFailed, fmt.Errorf("send the master key: %w", err)
	}
	return observe.ResultOK, nil
}

func (h *handler) unlock(w http.ResponseWriter, r *http.Request) (observe.Result, error) {
	epoch, err := parseEpoch(r.Header)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return observe.ResultRefused, err
	}
	key, err := readKey(r.Body, r.ContentLength)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return observe.ResultRefused, err
	}
	snapshot, err := h.machine.Unlock(epoch, key)
	switch {
	case errors.Is(err, state.ErrPair):
		h.answer(w, http.StatusConflict, snapshot)
		return observe.ResultRefused, err
	case err != nil: // masterkey.ErrKeyID
		h.answer(w, http.StatusUnprocessableEntity, snapshot)
		return observe.ResultRefused, err
	}
	h.answer(w, http.StatusOK, snapshot)
	return observe.ResultOK, nil
}

func (h *handler) lock(w http.ResponseWriter, _ *http.Request) (observe.Result, error) {
	h.answer(w, http.StatusOK, h.machine.Lock())
	return observe.ResultOK, nil
}

func (h *handler) answer(w http.ResponseWriter, code int, s state.Snapshot) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	// An error means that the client is gone. It has no confirmation then and asks again.
	_ = json.MarshalWrite(w, Status{
		State:      s.State,
		KeyID:      h.cfg.KeyID,
		Epoch:      s.Pair.Epoch,
		Locked:     s.Pair.Locked,
		Version:    h.version,
		ConfigHash: h.cfg.Hash(),
	})
}

// connState records connections that ended without a TLS connection, for which there is never a request.
func (h *handler) connState(c net.Conn, s http.ConnState) {
	tc, ok := c.(*tls.Conn)
	if !ok || s != http.StateClosed {
		return
	}
	err := tc.HandshakeContext(context.Background()) // returns the result, the handshake is not repeated
	if err == nil {
		return
	}
	reason := observe.ReasonHandshake
	id, refused := h.identify(tc.ConnectionState())
	if refused != nil && id.Fingerprint != (config.Fingerprint{}) {
		reason = observe.ReasonCertificate
	}
	h.record(observe.OpConnection, observe.ResultRefused, reason, c.RemoteAddr().String(), id, err)
}

// errorLog passes what net/http reports on to the log of the program, except for failed handshakes. connState records those,
// and their text can contain much of what an unknown client has sent.
type errorLog struct{}

func (errorLog) Write(line []byte) (int, error) {
	if !bytes.HasPrefix(line, []byte("http: TLS handshake error ")) {
		log.Print(string(line))
	}
	return len(line), nil
}

// Serve answers requests on l with the configuration from pki.ControlServer until ctx ends, which is not an error, or the
// listener fails. It closes l. With a handler from NewHandler, refused connections are recorded too.
func Serve(ctx context.Context, l net.Listener, tlsConfig *tls.Config, h http.Handler) error {
	// HTTP/1 only: it is all that the API needs, and a flushed answer has left the process.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	srv := &http.Server{
		Handler:        h,
		TLSConfig:      tlsConfig,
		Protocols:      protocols,
		ReadTimeout:    serverTimeout, // also the limit for the handshake
		WriteTimeout:   serverTimeout,
		IdleTimeout:    serverTimeout,
		MaxHeaderBytes: maxHeaderBytes,
	}
	if h, ok := h.(*handler); ok {
		srv.ConnState = h.connState
		srv.ErrorLog = log.New(errorLog{}, "", 0)
	}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.ServeTLS(l, "", ""); ctx.Err() == nil {
		return fmt.Errorf("serve the control API: %w", err)
	}
	return nil
}
