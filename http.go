package tinyauth

import (
	"context"
	"errors"
	"net/http"
)

// DefaultHeader carries the token from the proxy to the services behind it. The
// proxy sets it after tiny-auth-ws has validated the session and STRIPS any copy
// the client sent; the services verify the signature either way, so a forged one
// is worth nothing.
const DefaultHeader = "X-Tiny-Auth-Token"

// FromRequest finds the token in the request's header and verifies it. Exactly one
// header is accepted: two are an attempt to have a service read one and a proxy
// another.
func (v *Verifier) FromRequest(r *http.Request, header string) (Identity, error) {
	if header == "" {
		header = DefaultHeader
	}
	values := r.Header.Values(header)
	switch len(values) {
	case 0:
		return Identity{}, ErrMissing
	case 1:
		return v.Verify(values[0])
	}
	return Identity{}, ErrMalformed
}

type ctxKey struct{}

// WithIdentity returns a context that carries id.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext is the identity Middleware verified for this request.
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(Identity)
	return id, ok
}

// MiddlewareOptions configure Middleware.
type MiddlewareOptions struct {
	// Header names the header the token is in. Default DefaultHeader.
	Header string

	// OnReject is told why a request was refused, for the log. The client is told
	// nothing but that it is unauthenticated. Optional.
	OnReject func(r *http.Request, err error)

	// Public says which requests need no identity (the health check, the login
	// card). Nil means none: everything is protected, and a route added later is
	// protected without anyone remembering to say so.
	Public func(r *http.Request) bool
}

// Middleware protects a handler: a request without a valid token is answered 401
// and never reaches it, and one with a valid token reaches it with the identity in
// its context (FromContext). It fails closed.
func Middleware(v *Verifier, o MiddlewareOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if o.Public != nil && o.Public(r) {
				next.ServeHTTP(w, r)
				return
			}
			id, err := v.FromRequest(r, o.Header)
			if err != nil {
				if o.OnReject != nil {
					o.OnReject(r, err)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthenticated"}` + "\n"))
				return
			}
			next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
		})
	}
}

// IsRejection says whether err is one of the reasons a token is refused, as
// opposed to a bug in the caller.
func IsRejection(err error) bool {
	for _, e := range []error{ErrMissing, ErrMalformed, ErrAlgorithm, ErrUnknownKey, ErrSignature, ErrIssuer, ErrClaims, ErrExpired, ErrNotYetValid, ErrLifetime, ErrNoKeys} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
