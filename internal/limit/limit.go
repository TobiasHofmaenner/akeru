// Package limit closes the connections of a source address that already has too many of them, before anything is read
// from them.
package limit

import (
	"net"
	"net/netip"
	"slices"
	"sync"
)

// PerSource is the number of connections that one source address may have open on one port.
//
// There is no limit for all addresses together. It would let one machine with many addresses keep out everyone else, also
// an operator or an alarm that wants to withdraw the key.
const PerSource = 8

type listener struct {
	net.Listener
	refused func(source netip.Addr)
	exempt  []netip.Addr

	mu   sync.Mutex
	open map[netip.Addr]int // without the addresses that have none
}

// New returns a listener that passes at most PerSource open connections of each source address and closes the others. It
// calls refused for each of them, from the goroutine that accepts connections. The addresses in exempt have no limit.
func New(l net.Listener, refused func(source netip.Addr), exempt ...netip.Addr) net.Listener {
	return &listener{Listener: l, refused: refused, exempt: exempt, open: make(map[netip.Addr]int)}
}

// Accept waits for the next connection from an address that has not reached its limit.
func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		source := Address(c.RemoteAddr())
		if slices.Contains(l.exempt, source) {
			return c, nil
		}
		if l.add(source) {
			return &conn{Conn: c, release: sync.OnceFunc(func() { l.remove(source) })}, nil
		}
		_ = c.Close()
		l.refused(source)
	}
}

func (l *listener) add(source netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[source] >= PerSource {
		return false
	}
	l.open[source]++
	return true
}

func (l *listener) remove(source netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[source]--; l.open[source] == 0 {
		delete(l.open, source)
	}
}

type conn struct {
	net.Conn
	release func()
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// Address returns the IP address of a TCP address, or the zero value, which belongs to no node. An IPv4 address has only
// one form, also if the socket accepts both versions of IP.
func Address(a net.Addr) netip.Addr {
	tcp, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.Addr{}
	}
	return tcp.AddrPort().Addr().Unmap()
}
