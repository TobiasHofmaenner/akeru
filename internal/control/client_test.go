package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

// The key must not leave the client before the server has proved that it is an instance.
func TestKeyIsOnlySentToInstances(t *testing.T) {
	a := newAuthority()
	admin := a.client(t, config.RoleAdmin)
	tests := []struct {
		name  string
		store *pki.Store
		want  string // empty: accepted
	}{
		{"instance", a.issue(t, pki.KindPeer), ""},
		{"rescue", a.issue(t, pki.KindRescue), "not that of a peer"},
		{"another authority", newAuthority().issue(t, pki.KindPeer), "unknown authority"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			addr := serve(t, pki.KMSServer(tt.store), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusTeapot)
			}))
			_, err := admin.Unlock(t.Context(), addr, 5, testKey())
			if tt.want == "" {
				if requests.Load() != 1 {
					t.Errorf("an instance got %d requests, %v", requests.Load(), err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v", err)
			}
			if requests.Load() != 0 {
				t.Error("a request was sent")
			}
		})
	}
}

func TestEveryCallConnectsAgain(t *testing.T) {
	a := newAuthority()
	c := a.client(t, config.RoleAdmin)
	connections := map[string]bool{}
	addr := serve(t, pki.KMSServer(a.issue(t, pki.KindPeer)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connections[r.RemoteAddr] = true
		_, _ = w.Write([]byte(`{"state":"Empty"}`))
	}))
	for range 2 {
		must(c.Status(t.Context(), addr))
	}
	if len(connections) != 2 {
		t.Errorf("2 calls used %d connections", len(connections))
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	a := newAuthority()
	admin := a.client(t, config.RoleAdmin)
	tlsConfig := pki.KMSServer(a.issue(t, pki.KindPeer))
	var followed atomic.Bool
	target := serve(t, tlsConfig, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Store(true) }))
	addr := serve(t, tlsConfig, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+target.String(), http.StatusTemporaryRedirect)
	}))
	_, err1 := admin.Status(t.Context(), addr)
	_, err2 := admin.Unlock(t.Context(), addr, 5, testKey())
	if err1 == nil || err2 == nil || followed.Load() {
		t.Errorf("got %v and %v, followed: %v", err1, err2, followed.Load())
	}
}

func TestMalformedAnswers(t *testing.T) {
	a := newAuthority()
	c := a.client(t, config.RolePeer)
	var answer http.HandlerFunc
	addr := serve(t, pki.KMSServer(a.issue(t, pki.KindPeer)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, r) }))
	key := string(testKey().Bytes())

	reply := func(code int, epoch, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if epoch != "" {
				w.Header().Set(EpochHeader, epoch)
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}
	for name, h := range map[string]http.HandlerFunc{
		"no epoch":       reply(200, "", key),
		"negative epoch": reply(200, "-5", key),
		"epoch too high": reply(200, strconv.FormatInt(state.MaxEpoch+1, 10), key),
		"no key":         reply(200, "5", ""),
		"key too short":  reply(200, "5", key[1:]),
		"key too long":   reply(200, "5", key+"k"),
		"zeros":          reply(200, "5", strings.Repeat("\x00", 32)),
		"error":          reply(500, "5", key),
		"cut off": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(EpochHeader, "5")
			w.Header().Set("Content-Length", "32")
			_, _ = w.Write([]byte(key[1:]))
		},
	} {
		answer = h
		k, epoch, err := c.Key(t.Context(), addr)
		if err == nil || !k.Empty() || epoch != 0 {
			t.Errorf("key, %s: got epoch %d, %v", name, epoch, err)
		} else if strings.Contains(err.Error(), key[:4]) {
			t.Errorf("key, %s: the error contains key material", name)
		}
	}
	for name, h := range map[string]http.HandlerFunc{
		"no JSON":       reply(200, "", "x"),
		"no state":      reply(200, "", "{}"),
		"unknown state": reply(200, "", `{"state":"Other"}`),
		// An instance that adopted this could never be unlocked again, and all others would learn it from there.
		"epoch too high": reply(200, "", fmt.Sprintf(`{"state":"Locked","locked":true,"epoch":%d}`, state.MaxEpoch+1)),
		"negative epoch": reply(200, "", `{"state":"Empty","epoch":-1}`),
		"endless":        reply(200, "", `{"state":"Empty"`+strings.Repeat(" ", maxStatusBytes)+"}"),
		"error":          reply(500, "", `{"state":"Empty"}`),
	} {
		answer = h
		if s, err := c.Status(t.Context(), addr); err == nil || s != (Status{}) {
			t.Errorf("status, %s: got %+v, %v", name, s, err)
		}
	}
	answer = reply(200, "", fmt.Sprintf(`{"state":"Locked","locked":true,"epoch":%d}`, state.MaxEpoch))
	if _, err := c.Status(t.Context(), addr); err != nil {
		t.Errorf("the highest epoch: %v", err)
	}
	// An instance of another version may know more fields.
	answer = reply(200, "", `{"state":"Empty","new":1}`)
	if _, err := c.Status(t.Context(), addr); err != nil {
		t.Errorf("a new field: %v", err)
	}
}

func TestCallsEnd(t *testing.T) {
	t.Parallel()
	a := newAuthority()
	c := a.client(t, config.RoleAdmin)
	l := must(net.Listen("tcp", net.JoinHostPort(loopback, "0"))) // accepts connections, but never answers
	defer l.Close()
	addr := netip.MustParseAddrPort(l.Addr().String())

	key := testKey()
	start := time.Now()
	_, err := c.Unlock(t.Context(), addr, 5, key)
	key.Wipe() // the race detector would report that the call still reads it
	if d := time.Since(start); err == nil || d < callTimeout || d > 2*callTimeout {
		t.Errorf("ended after %s with %v", d, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Unlock(ctx, addr, 5, testKey()); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: got %v", err)
	}
	if _, _, err := c.Key(ctx, addr); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: got %v", err)
	}
}

func TestInvalidCalls(t *testing.T) {
	a := newAuthority()
	c := a.client(t, config.RoleAdmin)
	if _, err := c.Unlock(t.Context(), netip.MustParseAddrPort("127.0.0.1:1"), 5, masterkey.Key{}); !errors.Is(err, masterkey.ErrNoKey) {
		t.Errorf("no key: got %v", err)
	}
	var none netip.AddrPort
	_, err1 := c.Status(t.Context(), none)
	_, err2 := c.Lock(t.Context(), none)
	_, err3 := c.Unlock(t.Context(), none, 5, testKey())
	_, _, err4 := c.Key(t.Context(), none)
	for _, err := range []error{err1, err2, err3, err4} {
		if err == nil {
			t.Error("no error without an address")
		}
	}
}
