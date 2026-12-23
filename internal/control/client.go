package control

import (
	"bytes"
	"context"
	"crypto/tls"
	json "encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"sync"

	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

type client struct {
	http *http.Client
}

// NewClient returns a Client that uses the configuration from pki.ControlClient.
func NewClient(tlsConfig *tls.Config) Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &client{&http.Client{
		Timeout: callTimeout,
		Transport: &http.Transport{
			Proxy:           nil, // instances are reached directly, whatever the environment says
			TLSClientConfig: tlsConfig,
			Protocols:       protocols,
			// Every call verifies the instance again, and never waits for a connection to a machine that has restarted.
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: maxHeaderBytes,
		},
		// The API has no redirects. Following one could send the master key to another place.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *client) Status(ctx context.Context, instance netip.AddrPort) (Status, error) {
	req, err := newRequest(ctx, instance, http.MethodGet, "status")
	if err != nil {
		return Status{}, err
	}
	return c.status(req)
}

func (c *client) Lock(ctx context.Context, instance netip.AddrPort) (Status, error) {
	req, err := newRequest(ctx, instance, http.MethodPost, "lock")
	if err != nil {
		return Status{}, err
	}
	return c.status(req)
}

func (c *client) Unlock(ctx context.Context, instance netip.AddrPort, epoch int64, key masterkey.Key) (Status, error) {
	if key.Empty() {
		return Status{}, masterkey.ErrNoKey
	}
	req, err := newRequest(ctx, instance, http.MethodPost, "unlock")
	if err != nil {
		return Status{}, err
	}
	req.Header.Set(EpochHeader, strconv.FormatInt(epoch, 10))
	body := &keyBody{Reader: bytes.NewReader(key.Bytes()), closed: make(chan struct{})}
	req.Body, req.ContentLength = body, masterkey.Size
	// After a timeout, net/http can return while it still reads the body. The caller may overwrite the key then.
	defer func() { <-body.closed }()
	return c.status(req)
}

func (c *client) Key(ctx context.Context, instance netip.AddrPort) (masterkey.Key, int64, error) {
	req, err := newRequest(ctx, instance, http.MethodGet, "key")
	if err != nil {
		return masterkey.Key{}, 0, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return masterkey.Key{}, 0, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return masterkey.Key{}, 0, ErrForbidden
	case http.StatusConflict:
		return masterkey.Key{}, 0, ErrNotHolding
	default:
		return masterkey.Key{}, 0, unexpected(resp)
	}
	epoch, err := parseEpoch(resp.Header)
	if err != nil {
		return masterkey.Key{}, 0, err
	}
	key, err := readKey(resp.Body, resp.ContentLength)
	if err != nil {
		return masterkey.Key{}, 0, err
	}
	return key, epoch, nil
}

func newRequest(ctx context.Context, instance netip.AddrPort, method, call string) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, method, fmt.Sprintf("https://%s/v1/%s", instance, call), nil)
}

// status sends a request that is answered with a Status.
func (c *client) status(req *http.Request) (Status, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return Status{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusConflict, http.StatusUnprocessableEntity:
	case http.StatusForbidden:
		return Status{}, ErrForbidden
	default:
		return Status{}, unexpected(resp)
	}

	var s Status
	if err := json.UnmarshalRead(io.LimitReader(resp.Body, maxStatusBytes), &s); err != nil {
		return Status{}, fmt.Errorf("read the status: %w", err)
	}
	if s.State != state.Empty && s.State != state.Holding && s.State != state.Locked {
		return Status{}, fmt.Errorf("the instance reports the unknown state %q", s.State)
	}
	if err := checkEpoch(s.Epoch); err != nil {
		return Status{}, fmt.Errorf("the instance reports a pair that cannot exist: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusConflict:
		return s, &PairError{Status: s}
	case http.StatusUnprocessableEntity:
		return s, ErrKeyID
	}
	return s, nil
}

func unexpected(resp *http.Response) error {
	return fmt.Errorf("unexpected answer %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
}

// keyBody reads directly from a master key, and signals when net/http does not need it any more.
type keyBody struct {
	io.Reader
	once   sync.Once
	closed chan struct{}
}

func (b *keyBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}
