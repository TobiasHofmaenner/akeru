package limit

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
)

// script is a listener that returns connections from the given addresses, and then an error.
type script struct {
	net.Listener
	sources []string
}

func (s *script) Accept() (net.Conn, error) {
	if len(s.sources) == 0 {
		return nil, net.ErrClosed
	}
	c := &fakeConn{source: netip.MustParseAddr(s.sources[0])}
	s.sources = s.sources[1:]
	return c, nil
}

type fakeConn struct {
	net.Conn
	source netip.Addr
	closed int
}

func (c *fakeConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(c.source, 1000))
}
func (c *fakeConn) Close() error { c.closed++; return nil }

func repeat(source string, n int) []string { return slices.Repeat([]string{source}, n) }

func accept(t *testing.T, l net.Listener) net.Conn {
	t.Helper()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLimit(t *testing.T) {
	var refused []netip.Addr
	s := &script{sources: slices.Concat(
		repeat("192.0.2.1", PerSource),
		repeat("::ffff:192.0.2.1", 2), // the same address in the form of a dual stack socket: both are refused
		repeat("2001:db8::1", 1),      // others are not affected
	)}
	l := New(s, func(a netip.Addr) { refused = append(refused, a) })
	var open []net.Conn
	for range PerSource {
		open = append(open, accept(t, l))
	}
	if got := Address(accept(t, l).RemoteAddr()); got != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("accepted a connection from %s", got)
	}
	if one := netip.MustParseAddr("192.0.2.1"); !slices.Equal(refused, []netip.Addr{one, one}) {
		t.Errorf("refused %v", refused)
	}

	// A closed connection makes room for exactly one, however often it is closed.
	for range 3 {
		_ = open[0].Close()
	}
	s.sources = repeat("192.0.2.1", 2)
	accept(t, l)
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) || len(refused) != 3 {
		t.Errorf("got %v, %d refused", err, len(refused))
	}
	for _, c := range open[1:] {
		_ = c.Close()
	}
	if n := len(l.(*listener).open); n != 2 {
		t.Errorf("%d addresses are remembered, want the 2 with open connections", n)
	}
}

func TestExempt(t *testing.T) {
	s := &script{sources: repeat("::ffff:192.0.2.11", 10*PerSource)}
	l := New(s, func(a netip.Addr) { t.Errorf("refused %s", a) }, netip.MustParseAddr("192.0.2.11"))
	for range 10 * PerSource {
		accept(t, l)
	}
}

func TestRefusedIsClosed(t *testing.T) {
	c := &fakeConn{source: netip.MustParseAddr("192.0.2.1")}
	l := New(&one{c: c}, func(netip.Addr) {})
	l.(*listener).open[c.source] = PerSource
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) || c.closed != 1 {
		t.Errorf("got %v, closed %d times", err, c.closed)
	}
}

type one struct {
	net.Listener
	c net.Conn
}

func (o *one) Accept() (net.Conn, error) {
	c := o.c
	if o.c = nil; c == nil {
		return nil, net.ErrClosed
	}
	return c, nil
}

func TestAddress(t *testing.T) {
	if a := Address(&net.UnixAddr{Name: "socket"}); a.IsValid() {
		t.Errorf("got %s for an address that is not TCP", a)
	}
}
