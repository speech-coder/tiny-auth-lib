package tinyauth

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

// keyFor is a deterministic key, so a failure is the same failure next time.
func keyFor(name string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("tinyauth test key " + name))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey), priv
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// rig is a signer and a verifier that trust each other, on one clock.
type rig struct {
	t   *testing.T
	clk *clock
	s   *Signer
	v   *Verifier
	pub ed25519.PublicKey
	prv ed25519.PrivateKey
}

func newRig(t *testing.T) *rig {
	t.Helper()
	pub, prv := keyFor("one")
	clk := &clock{t0}
	s, err := NewSigner(SignerOptions{KeyID: "k1", Issuer: "tiny-auth-ws", Key: prv, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(VerifierOptions{Keys: map[string]ed25519.PublicKey{"k1": pub}, Issuer: "tiny-auth-ws", Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	return &rig{t: t, clk: clk, s: s, v: v, pub: pub, prv: prv}
}

func (r *rig) token() string {
	r.t.Helper()
	tok, err := r.s.Sign("alice", "laptop")
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

// forge signs ANY header and claims with a key the verifier trusts, to test what the
// verifier makes of a token whose signature is fine and whose contents are not.
func forge(t *testing.T, prv ed25519.PrivateKey, hdr, clm any) string {
	t.Helper()
	enc := func(v any) string {
		if s, ok := v.(string); ok { // raw text, for what is not JSON
			return b64([]byte(s))
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b64(b)
	}
	signing := enc(hdr) + "." + enc(clm)
	return signing + "." + b64(ed25519.Sign(prv, []byte(signing)))
}

func goodClaims() map[string]any {
	return map[string]any{"iss": "tiny-auth-ws", "sub": "alice", "dev": "laptop", "iat": t0.Unix(), "exp": t0.Add(time.Minute).Unix()}
}

func goodHeader() map[string]any { return map[string]any{"alg": "EdDSA", "kid": "k1", "typ": "JWT"} }

func with(m map[string]any, kv ...any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(out, kv[i].(string))
		} else {
			out[kv[i].(string)] = kv[i+1]
		}
	}
	return out
}

func hs256(key []byte, signing string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(signing))
	return b64(m.Sum(nil))
}
