package tinyauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func serve(h http.Handler, header string, values ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/api/store/list", nil)
	for _, v := range values {
		r.Header.Add(header, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestFromRequestReadsExactlyOneHeader(t *testing.T) {
	r := newRig(t)
	tok := r.token()
	req := func(header string, values ...string) *http.Request {
		q := httptest.NewRequest("GET", "/", nil)
		for _, v := range values {
			q.Header.Add(header, v)
		}
		return q
	}
	if id, err := r.v.FromRequest(req(DefaultHeader, tok), ""); err != nil || id.UserID != "alice" {
		t.Errorf("%+v %v", id, err)
	}
	if id, err := r.v.FromRequest(req("X-Other", tok), "X-Other"); err != nil || id.UserID != "alice" {
		t.Errorf("a named header: %+v %v", id, err)
	}
	if _, err := r.v.FromRequest(req(DefaultHeader), ""); !errors.Is(err, ErrMissing) {
		t.Errorf("none: %v", err)
	}
	if _, err := r.v.FromRequest(req("X-Other", tok), ""); !errors.Is(err, ErrMissing) {
		t.Errorf("in another header than the one asked for: %v", err)
	}
	// Two copies, even two good ones: a proxy and a service could read different ones.
	if _, err := r.v.FromRequest(req(DefaultHeader, tok, tok), ""); !errors.Is(err, ErrMalformed) {
		t.Errorf("two: %v", err)
	}
	if _, err := r.v.FromRequest(req(DefaultHeader, tok, "junk"), ""); !errors.Is(err, ErrMalformed) {
		t.Errorf("a good one and a bad one: %v", err)
	}
	// A bearer header is not the identity.
	q := httptest.NewRequest("GET", "/", nil)
	q.Header.Set("Authorization", "Bearer "+tok)
	if _, err := r.v.FromRequest(q, ""); !errors.Is(err, ErrMissing) {
		t.Errorf("Authorization: %v", err)
	}
}

func TestMiddlewareLetsAVerifiedRequestThroughWithItsIdentity(t *testing.T) {
	r := newRig(t)
	var got Identity
	var ok bool
	h := Middleware(r.v, MiddlewareOptions{})(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		got, ok = FromContext(q.Context())
		w.WriteHeader(204)
	}))
	if w := serve(h, DefaultHeader, r.token()); w.Code != 204 || !ok || got.UserID != "alice" || got.DeviceID != "laptop" {
		t.Errorf("%d %+v %v", w.Code, got, ok)
	}
}

func TestMiddlewareFailsClosedAndSaysNothingAboutWhy(t *testing.T) {
	r := newRig(t)
	reached := 0
	var reasons []error
	h := Middleware(r.v, MiddlewareOptions{OnReject: func(_ *http.Request, err error) { reasons = append(reasons, err) }})(
		http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { reached++ }))
	good := r.token()

	r.clk.t = t0.Add(time.Hour)
	expired := serve(h, DefaultHeader, good)
	r.clk.t = t0
	_, other := keyFor("two")
	forged := forge(t, other, goodHeader(), goodClaims())

	for name, w := range map[string]*httptest.ResponseRecorder{
		"no header": serve(h, DefaultHeader), "expired": expired, "forged": serve(h, DefaultHeader, forged),
		"junk": serve(h, DefaultHeader, "junk"), "two": serve(h, DefaultHeader, good, good), "a bare user id": serve(h, "X-User", "alice"),
	} {
		if w.Code != 401 || w.Header().Get("Content-Type") != "application/json" || strings.TrimSpace(w.Body.String()) != `{"error":"unauthenticated"}` {
			t.Errorf("%s: %d %q", name, w.Code, w.Body.String())
		}
	}
	if reached != 0 {
		t.Errorf("the handler was reached %d times by requests with no valid token", reached)
	}
	if len(reasons) != 6 {
		t.Fatalf("OnReject told of %d refusals, want 6", len(reasons))
	}
	for _, e := range reasons {
		if !IsRejection(e) {
			t.Errorf("%v", e)
		}
	}
	// In the order the requests were made: the expired one first, then the others as listed.
	if !errors.Is(reasons[0], ErrExpired) || !errors.Is(reasons[1], ErrMissing) || !errors.Is(reasons[2], ErrSignature) || !errors.Is(reasons[3], ErrMalformed) || !errors.Is(reasons[4], ErrMalformed) || !errors.Is(reasons[5], ErrMissing) {
		t.Errorf("the log was not told the real reasons: %v", reasons)
	}
}

// Every route is protected unless it is named as public, so a route added later is
// protected without anyone remembering to say so.
func TestMiddlewareProtectsEverythingUnlessItIsNamedPublic(t *testing.T) {
	r := newRig(t)
	reached := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { reached++ })
	closed := Middleware(r.v, MiddlewareOptions{})(next)
	for _, path := range []string{"/", "/api/health", "/api/store/list", "/anything/at/all", "/api/new-route-added-next-year"} {
		w := httptest.NewRecorder()
		closed.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 401 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	open := Middleware(r.v, MiddlewareOptions{Public: func(q *http.Request) bool { return q.URL.Path == "/api/health" }})(next)
	w := httptest.NewRecorder()
	open.ServeHTTP(w, httptest.NewRequest("GET", "/api/health", nil))
	if w.Code != 200 || reached != 1 {
		t.Errorf("the public route: %d, reached %d", w.Code, reached)
	}
	w = httptest.NewRecorder()
	open.ServeHTTP(w, httptest.NewRequest("GET", "/api/store/list", nil))
	if w.Code != 401 || reached != 1 {
		t.Errorf("a protected route beside it: %d, reached %d", w.Code, reached)
	}
	// A public route that is given a token does not need it, and is not given an identity by it.
	var ok bool
	probe := Middleware(r.v, MiddlewareOptions{Public: func(*http.Request) bool { return true }})(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		_, ok = FromContext(q.Context())
	}))
	serve(probe, DefaultHeader, r.token())
	if ok {
		t.Error("a public route was given an identity it did not ask for")
	}
}

func TestAnIdentityIsOnlyEverTheOneThatWasVerified(t *testing.T) {
	if _, ok := FromContext(httptest.NewRequest("GET", "/", nil).Context()); ok {
		t.Error("an identity from nowhere")
	}
	id := Identity{UserID: "u"}
	if got, ok := FromContext(WithIdentity(httptest.NewRequest("GET", "/", nil).Context(), id)); !ok || got.UserID != "u" {
		t.Errorf("%+v %v", got, ok)
	}
}

func TestOnlyTheReasonsForRefusingATokenAreRejections(t *testing.T) {
	for _, e := range []error{ErrMissing, ErrMalformed, ErrAlgorithm, ErrUnknownKey, ErrSignature, ErrIssuer, ErrClaims, ErrExpired, ErrNotYetValid, ErrLifetime} {
		if !IsRejection(e) {
			t.Errorf("%v", e)
		}
	}
	if IsRejection(errors.New("disk full")) || IsRejection(nil) {
		t.Error("a bug in the caller is not a rejection")
	}
}
