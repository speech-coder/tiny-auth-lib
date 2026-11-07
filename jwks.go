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

// privateMembers are the members of a JWK that hold private key material. A public
// key set that has one is a private key about to be shared: refused, not ignored.
var privateMembers = map[string]bool{"d": true, "p": true, "q": true, "dp": true, "dq": true, "qi": true, "k": true, "oth": true}

// ParseKeySet reads a JWK Set into the map a Verifier takes. It is as strict as a
// token is: a member is matched by its exact name, once (encoding/json would match
// "KTY" to "kty" and let the later of two "kid"s win), a key may have only the members
// of a public Ed25519 key, one with private key material is refused, and so is
// anything that is not an Ed25519 public key with an id, a key that is a point of
// small order, an empty set, and a key id that appears twice. A key set is not
// something to half read.
func ParseKeySet(data []byte) (map[string]ed25519.PublicKey, error) {
	top, err := strictObject(data)
	if err != nil {
		return nil, fmt.Errorf("tinyauth: key set: %w", err)
	}
	var rawKeys []json.RawMessage
	if err := json.Unmarshal(top["keys"], &rawKeys); err != nil || len(rawKeys) == 0 {
		return nil, errors.New("tinyauth: key set has no keys")
	}
	out := make(map[string]ed25519.PublicKey, len(rawKeys))
	for i, rawKey := range rawKeys {
		members, err := strictObject(rawKey)
		if err != nil {
			return nil, fmt.Errorf("tinyauth: key %d: %w", i, err)
		}
		var k jwk
		for name, value := range members {
			var target *string
			switch name {
			case "kty":
				target = &k.Kty
			case "crv":
				target = &k.Crv
			case "kid":
				target = &k.Kid
			case "x":
				target = &k.X
			case "use":
				target = &k.Use
			case "alg":
				target = &k.Alg
			default:
				if privateMembers[name] {
					return nil, fmt.Errorf("tinyauth: key %d holds private key material (%q): a key set is public", i, name)
				}
				return nil, fmt.Errorf("tinyauth: key %d has a member that is not allowed", i)
			}
			if err := json.Unmarshal(value, target); err != nil {
				return nil, fmt.Errorf("tinyauth: key %d: %q is not a string", i, name)
			}
		}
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
		if err := checkPublicKey(ed25519.PublicKey(x)); err != nil {
			return nil, fmt.Errorf("tinyauth: key %q cannot be used: %v", k.Kid, err)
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
		if !validKeyID(kid) || len(keys[kid]) != ed25519.PublicKeySize || checkPublicKey(keys[kid]) != nil {
			return nil, fmt.Errorf("tinyauth: key %q cannot be written", kid)
		}
		set.Keys = append(set.Keys, jwk{Kty: "OKP", Crv: "Ed25519", Kid: kid, X: base64.RawURLEncoding.EncodeToString(keys[kid]), Use: "sig", Alg: algorithm})
	}
	return json.MarshalIndent(set, "", "  ")
}
