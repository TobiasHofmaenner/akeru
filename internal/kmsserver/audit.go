package kmsserver

import (
	"context"

	"github.com/siderolabs/kms-client/api/kms"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
)

// audit records every request once, after it was answered. It is not part of the handlers, because gRPC refuses some
// requests before they reach a handler, for example one that is too large.
type audit struct {
	cfg *config.Config
	rec observe.Recorder
}

type operationKey struct{}

// TagRPC keeps the operation for HandleRPC. Other methods than these two do not exist and never reach stats.End.
func (a audit) TagRPC(ctx context.Context, info *stats.RPCTagInfo) context.Context {
	operation := observe.OpUnseal
	if info.FullMethodName == kms.KMSService_Seal_FullMethodName {
		operation = observe.OpSeal
	}
	return context.WithValue(ctx, operationKey{}, operation)
}

func (a audit) HandleRPC(ctx context.Context, s stats.RPCStats) {
	switch s := s.(type) {
	case *stats.OutPayload:
		// The response is encoded, so the passphrase in it is not needed any more.
		if r, ok := s.Payload.(*kms.Response); ok {
			masterkey.Wipe(r.Data)
		}
	case *stats.End:
		source := requester(ctx)
		node, _ := a.cfg.NodeByAddress(source)
		a.rec.Record(observe.Event{
			Operation: ctx.Value(operationKey{}).(observe.Operation),
			Result:    result(s.Error),
			Node:      node.Name,
			Source:    source,
			Err:       s.Error,
		})
	}
}

func (audit) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context { return ctx }
func (audit) HandleConn(context.Context, stats.ConnStats)                       {}

func result(err error) observe.Result {
	switch status.Code(err) {
	case codes.OK:
		return observe.ResultOK
	case codes.InvalidArgument, codes.PermissionDenied, codes.FailedPrecondition, codes.ResourceExhausted:
		return observe.ResultRefused
	default:
		return observe.ResultFailed
	}
}
