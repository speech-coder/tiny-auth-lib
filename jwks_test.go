package tinyauth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestAKeySetRoundTripsAndIsStable(t *testing.T) {
	p1, _ := keyFor("one")
	p2, _ := keyFor("two")
	keys := map[string]ed25519.PublicKey{"k2": p2, "k1": p1}
	out, err := MarshalKeySet(keys)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := MarshalKeySet(keys)
	if string(out) != string(again) {
		t.Error("the output is not stable")
	}
	if strings.Index(string(out), `"k1"`) > strings.Index(string(out), `"k2"`) {
		t.Errorf("not sorted by key id:\n%s", out)
	}
	got, err := ParseKeySet(out)
	if err != nil || len(got) != 2 || string(got["k1"]) != string(p1) || string(got["k2"]) != string(p2) {
		t.Errorf("%v %v", got, err)
	}
	// And what it writes is a JWK Set that other tools read: RFC 8037 shape.
	var raw struct{ Keys []map[string]string }
	if err := json.Unmarshal(out, &raw); err != nil || raw.Keys[0]["kty"] != "OKP" || raw.Keys[0]["crv"] != "Ed25519" || raw.Keys[0]["x"] == "" {
		t.Errorf("%s", out)
	}
}

// The public key in RFC 8037, appendix A.2, as a key set an operator could write by hand.
func TestAKeySetWrittenByHandIsRead(t *testing.T) {
	set := `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"rfc8037","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`
	keys, err := ParseKeySet([]byte(set))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := base64.RawURLEncoding.DecodeString("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
	if string(keys["rfc8037"]) != string(want) {
		t.Error("the key was read wrongly")
	}
}

func TestAKeySetThatIsNotWhollyUsableIsRefused(t *testing.T) {
	x, _ := keyFor("one")
	good := base64.RawURLEncoding.EncodeToString(x)
	key := func(extra string) string {
		return `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + good + `"` + extra + `}]}`
	}
	if _, err := ParseKeySet([]byte(key(""))); err != nil {
		t.Fatalf("the control case: %v", err)
	}
	for name, set := range map[string]string{
		"not JSON":          `{`,
		"no keys":           `{"keys":[]}`,
		"no keys member":    `{}`,
		"RSA":               `{"keys":[{"kty":"RSA","kid":"k1","n":"AQAB","e":"AQAB"}]}`,
		"another curve":     `{"keys":[{"kty":"OKP","crv":"X25519","kid":"k1","x":"` + good + `"}]}`,
		"no kid":            `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + good + `"}]}`,
		"a bad kid":         `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a b","x":"` + good + `"}]}`,
		"a short x":         `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"AAAA"}]}`,
		"padded x":          `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + good + `="}]}`,
		"x not base64url":   `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"!!!!"}]}`,
		"for encryption":    key(`,"use":"enc"`),
		"for another alg":   key(`,"alg":"RS256"`),
		"a duplicate id":    `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + good + `"},{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + good + `"}]}`,
		"one good, one bad": `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + good + `"},{"kty":"RSA","kid":"k2"}]}`,
	} {
		if keys, err := ParseKeySet([]byte(set)); err == nil {
			t.Errorf("%s was accepted: %v", name, keys)
		}
	}
	for _, ok := range []string{key(`,"use":"sig"`), key(`,"alg":"EdDSA"`)} {
		if _, err := ParseKeySet([]byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if _, err := MarshalKeySet(nil); err == nil {
		t.Error("an empty set was written")
	}
	if _, err := MarshalKeySet(map[string]ed25519.PublicKey{"k1": make(ed25519.PublicKey, 3)}); err == nil {
		t.Error("a short key was written")
	}
}

// What an operator writes beside a service is what the service ends up trusting.
func TestAVerifierBuiltFromAKeySetVerifiesTheSignersTokens(t *testing.T) {
	r := newRig(t)
	set, err := MarshalKeySet(map[string]ed25519.PublicKey{"k1": r.pub})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseKeySet(set)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(VerifierOptions{Keys: keys, Issuer: "tiny-auth-ws", Now: r.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := v.Verify(r.token()); err != nil || id.UserID != "alice" {
		t.Errorf("%+v %v", id, err)
	}
}
