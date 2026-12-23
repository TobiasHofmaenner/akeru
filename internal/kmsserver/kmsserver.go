// Package kmsserver answers the Seal and Unseal requests of Talos nodes while a master key is held.
package kmsserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"
	"uuid"

	"github.com/siderolabs/kms-client/api/kms"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
	"github.com/TobiasHofmaenner/akeru/internal/seal"
)

// The limits of section 6.2 of the design. The one for connections is limit.PerSource.
const (
	maxStreams       = 4 // per connection
	maxMessageSize   = 4 << 10
	handshakeTimeout = 5 * time.Second
	requestTimeout   = 10 * time.Second
)

// KeySource lends the keys of nodes, and never the master key itself. An instance uses its state.Machine, a rescue uses a
// masterkey.Slot.
type KeySource interface {
	// UseNode calls f with the key of the node and returns its error, or returns masterkey.ErrNoKey without calling f. The
	// key cannot be withdrawn while f runs, so f is the last step of a handler and does nothing but the encryption or
	// decryption.
	UseNode(node uuid.UUID, f func(masterkey.NodeKey) error) error
	// Held reports whether a master key is held. The channel is closed when that changes.
	Held() (held bool, changed <-chan struct{})
}

// Run serves the KMS API until ctx ends. It calls listen whenever keys starts to hold a key, and closes the listener and
// all connections when that ends. If listen fails, Run returns the error. tlsConfig comes from pki.KMSServer.
//
// A handler that gets masterkey.ErrNoKey does not answer, because Talos would not try another instance after an answer.
// It waits until its connection is closed.
func Run(ctx context.Context, listen func() (net.Listener, error), tlsConfig *tls.Config, cfg *config.Config,
	keys KeySource, rec observe.Recorder) error {
	for ctx.Err() == nil {
		held, changed := keys.Held()
		if !held {
			select {
			case <-ctx.Done():
			case <-changed:
			}
			continue
		}
		inner, err := listen()
		if err != nil {
			return fmt.Errorf("open the KMS port: %w", err)
		}
		if err := serve(ctx, changed, newListener(inner, cfg, rec), tlsConfig, &service{cfg: cfg, keys: keys}); err != nil {
			return fmt.Errorf("serve the KMS port: %w", err)
		}
	}
	return nil
}

// serve answers requests until ctx ends, changed is closed or the listener fails. When it returns, l and all connections
// are closed and no handler is running.
func serve(ctx context.Context, changed <-chan struct{}, l *listener, tlsConfig *tls.Config, s *service) error {
	server := grpc.NewServer(
		grpc.Creds(handshake{credentials.NewTLS(tlsConfig), l.rec}),
		grpc.ConnectionTimeout(handshakeTimeout),
		grpc.MaxConcurrentStreams(maxStreams),
		grpc.MaxRecvMsgSize(maxMessageSize),
		grpc.MaxHeaderListSize(maxMessageSize), // the default is 16 MiB
		grpc.StatsHandler(audit{cfg: s.cfg, rec: l.rec}),
		grpc.WaitForHandlers(true),
	)
	kms.RegisterKMSServiceServer(server, s)

	failed := make(chan error, 1)
	go func() { failed <- server.Serve(l) }()
	defer func() {
		server.Stop()
		// Stop closes l only if Serve has already begun. The port has to be free before Run opens it again.
		_ = l.Close()
	}()
	select {
	case <-ctx.Done():
		return nil
	case <-changed:
		return nil
	case err := <-failed:
		return err
	}
}

// service implements the gRPC service of Talos.
type service struct {
	kms.UnimplementedKMSServiceServer

	cfg  *config.Config
	keys KeySource
}

// Seal encrypts a volume passphrase for the node that asks.
func (s *service) Seal(ctx context.Context, req *kms.Request) (*kms.Response, error) {
	defer masterkey.Wipe(req.Data)
	return s.answer(ctx, req, seal.Seal)
}

// Unseal decrypts a volume passphrase for the node that asks.
func (s *service) Unseal(ctx context.Context, req *kms.Request) (*kms.Response, error) {
	return s.answer(ctx, req, seal.Unseal)
}

func (s *service) answer(ctx context.Context, req *kms.Request,
	operation func(masterkey.NodeKey, []byte) ([]byte, error)) (*kms.Response, error) {
	id, err := uuid.Parse(req.NodeUuid)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "the node UUID is not a UUID")
	}
	node, ok := s.cfg.NodeByAddress(requester(ctx))
	if !ok || node.UUID != id {
		return nil, status.Errorf(codes.PermissionDenied, "the node UUID %s does not belong to this address", id)
	}

	var data []byte
	err = s.keys.UseNode(id, func(key masterkey.NodeKey) error {
		var err error
		data, err = operation(key, req.Data)
		return err
	})
	switch {
	case err == nil:
		return &kms.Response{Data: data}, nil
	case errors.Is(err, seal.ErrPassphraseSize), errors.Is(err, seal.ErrBlobSize), errors.Is(err, seal.ErrVersion),
		errors.Is(err, seal.ErrDecrypt):
		return nil, status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, seal.ErrKeyID):
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	// The reason lies in this instance, usually masterkey.ErrNoKey. An answer would keep the node from trying the next one,
	// so there is none: the context ends with the connection.
	<-ctx.Done()
	return nil, status.Error(codes.Unavailable, err.Error())
}
