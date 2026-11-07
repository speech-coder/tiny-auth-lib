package tinyauth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// The keys a verifier trusts travel as a JWK Set (RFC 7517) of Ed25519 keys (RFC
// 8037): {"keys":[{"kty":"OKP","crv":"Ed25519","kid":"...","x":"<base64url>"}]}.
// A file of that shape is what an operator puts beside a service, what
// tiny-auth-ws can publish, and what any JWT tool reads.

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
}

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

// ParseKeySet reads a JWK Set into the map a Verifier takes. Anything that is not
// an Ed25519 public key with an id is an error, and so is an empty set or a key id
// that appears twice: a key set is not something to half read.
func ParseKeySet(data []byte) (map[string]ed25519.PublicKey, error) {
	var set jwkSet
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("tinyauth: key set: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("tinyauth: key set has no keys")
	}
	out := make(map[string]ed25519.PublicKey, len(set.Keys))
	for i, k := range set.Keys {
		switch {
		case k.Kty != "OKP" || k.Crv != "Ed25519":
			return nil, fmt.Errorf("tinyauth: key %d is not an Ed25519 key (kty OKP, crv Ed25519)", i)
		case !validKeyID(k.Kid):
			return nil, fmt.Errorf("tinyauth: key %d has no usable kid", i)
		case k.Use != "" && k.Use != "sig":
			return nil, fmt.Errorf("tinyauth: key %q is not for signatures", k.Kid)
		case k.Alg != "" && k.Alg != algorithm:
			return nil, fmt.Errorf("tinyauth: key %q is for %s, not EdDSA", k.Kid, k.Alg)
		}
		if _, dup := out[k.Kid]; dup {
			return nil, fmt.Errorf("tinyauth: key id %q appears twice", k.Kid)
		}
		x, err := segment(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("tinyauth: key %q is not a 32-byte Ed25519 public key", k.Kid)
		}
		out[k.Kid] = ed25519.PublicKey(x)
	}
	return out, nil
}

// MarshalKeySet writes keys as a JWK Set, sorted by id so the output is stable.
func MarshalKeySet(keys map[string]ed25519.PublicKey) ([]byte, error) {
	if len(keys) == 0 {
		return nil, errors.New("tinyauth: no keys to write")
	}
	ids := make([]string, 0, len(keys))
	for kid := range keys {
		ids = append(ids, kid)
	}
	sort.Strings(ids)
	var set jwkSet
	for _, kid := range ids {
		if !validKeyID(kid) || len(keys[kid]) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("tinyauth: key %q cannot be written", kid)
		}
		set.Keys = append(set.Keys, jwk{Kty: "OKP", Crv: "Ed25519", Kid: kid, X: base64.RawURLEncoding.EncodeToString(keys[kid]), Use: "sig", Alg: algorithm})
	}
	return json.MarshalIndent(set, "", "  ")
}
