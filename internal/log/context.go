package log

import (
	"context"
	"crypto/rand"
	"encoding/hex"
)

type ctxKey uint8

const (
	ctxRequestID ctxKey = iota + 1
	ctxJobID
	ctxSandboxID
	ctxOwnerID
)

// NewRequestID generates a random request correlation ID ("req_<24hex>").
func NewRequestID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "req_000000000000000000000000"
	}
	return "req_" + hex.EncodeToString(b[:])
}

// WithRequestID returns a child context carrying the request ID.
func WithRequestID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxRequestID, id)
}

// RequestID extracts the request ID from ctx, if present.
func RequestID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxRequestID).(string)
	return v
}

// WithJobID returns a child context carrying the job ID.
func WithJobID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxJobID, id)
}

// JobID extracts the job ID from ctx, if present.
func JobID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxJobID).(string)
	return v
}

// WithSandboxID returns a child context carrying the sandbox ID.
func WithSandboxID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxSandboxID, id)
}

// SandboxID extracts the sandbox ID from ctx, if present.
func SandboxID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxSandboxID).(string)
	return v
}

// WithOwnerID returns a child context carrying the owner ID.
func WithOwnerID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxOwnerID, id)
}

// OwnerID extracts the owner ID from ctx, if present.
func OwnerID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxOwnerID).(string)
	return v
}
