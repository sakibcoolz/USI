// Package requestid carries the request correlation ID in a context. It has
// no dependencies, so services and the audit recorder can read the ID
// without importing the HTTP layer.
package requestid

import "context"

type ctxKey struct{}

// With returns a context carrying id.
func With(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// From returns the request ID in ctx, or "" if none.
func From(ctx context.Context) string {
	id, _ := ctx.Value(ctxKey{}).(string)
	return id
}
