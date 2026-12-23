package kmsserver

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/limit"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
)

// listener passes only acceptable connections to gRPC and closes the others before the TLS handshake, so that the node
// tries the next instance.
type listener struct {
	net.Listener
	cfg *config.Config
	rec observe.Recorder

	mu     sync.Mutex
	closed bool
	conns  map[*conn]bool // the open ones
}

func newListener(inner net.Listener, cfg *config.Config, rec observe.Recorder) *listener {
	l := &listener{cfg: cfg, rec: rec, conns: make(map[*conn]bool)}
	l.Listener = limit.New(inner, func(source netip.Addr) { l.refused(source, observe.ReasonLimit) })
	return l
}

// Accept waits for the next connection from a listed address that has not reached its limit.
func (l *listener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		source := limit.Address(raw.RemoteAddr())
		if node, ok := l.cfg.NodeByAddress(source); ok {
			return l.admit(raw, source, node.Name), nil
		}
		_ = raw.Close()
		l.refused(source, observe.ReasonAddress)
	}
}

func (l *listener) refused(source netip.Addr, reason observe.Reason) {
	node, _ := l.cfg.NodeByAddress(source)
	l.rec.Record(observe.Event{
		Operation: observe.OpConnection,
		Result:    observe.ResultRefused,
		Reason:    reason,
		Node:      node.Name,
		Source:    source,
	})
}

func (l *listener) admit(raw net.Conn, source netip.Addr, node string) *conn {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := &conn{Conn: raw, listener: l, source: source, node: node}
	c.timer = time.AfterFunc(handshakeTimeout+requestTimeout, func() { _ = c.Close() })
	l.conns[c] = true
	if l.closed {
		_ = raw.Close() // accepted while the listener was closing, gRPC finds out when it reads
	}
	return c
}

// Close also closes all connections. gRPC would do that only after the handshakes in progress have ended.
func (l *listener) Close() error {
	err := l.Listener.Close()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for c := range l.conns {
		_ = c.Conn.Close()
	}
	return err
}

// conn is an open connection of a listed node.
type conn struct {
	net.Conn
	listener *listener
	source   netip.Addr
	node     string

	// timer closes the connection. Talos opens a connection for each request, so the time for a request is also the time
	// for a connection after its handshake. This covers a request that never ends, an answer that is never read and a
	// connection without any request.
	timer *time.Timer
}

func (c *conn) Close() error {
	c.listener.mu.Lock()
	delete(c.listener.conns, c)
	c.listener.mu.Unlock()
	c.timer.Stop()
	return c.Conn.Close()
}

// handshake records failed TLS handshakes and starts the time for the request.
type handshake struct {
	credentials.TransportCredentials
	rec observe.Recorder
}

func (h handshake) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	c := raw.(*conn) // from listener.Accept
	secure, info, err := h.TransportCredentials.ServerHandshake(raw)
	if err != nil {
		h.rec.Record(observe.Event{
			Operation: observe.OpConnection,
			Result:    observe.ResultFailed,
			Reason:    observe.ReasonHandshake,
			Node:      c.node,
			Source:    c.source,
			Err:       err,
		})
		return nil, nil, err
	}
	c.timer.Reset(requestTimeout)
	return secure, info, nil
}

// requester returns the source address of the connection of a request.
func requester(ctx context.Context) netip.Addr {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return netip.Addr{}
	}
	return limit.Address(p.Addr)
}
