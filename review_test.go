package tinyauth

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// --- from the independent review ---------------------------------------------------------------------------

// A user id becomes a folder name downstream ("users/<id>/"), so this library, which
// is the trust boundary, accepts only ids that are safe as one path segment anywhere:
// lowercase letters and digits, with . _ - inside, no longer than 128 bytes.
func TestOnlyOrdinaryIdsAreAcceptedByTheSignerAndTheVerifier(t *testing.T) {
	r := newRig(t)
	good := []string{"alice", "a", "u-1", "0190a1c2-5b3e-7000-8000-000000000001", "dev-user", "a.b_c-d", strings.Repeat("a", 128)}
	bad := []string{
		"", "..", ".", "../../etc", "a/b", `a\b`, "a b", " alice ", "alice ", "Alice", "CON.TXT", "-a", "a-", ".a", "a.", "_a",
		"é", "al\u202eice", "\u0085x", "\u0080", "x\u2028y", "a\x00b", "a\nb", "a%2fb", "a:b", "a@b", "a?b", "a*b",
		"a\xffb", strings.Repeat("a", 129), "ａlice", /* fullwidth */
	}
	for _, id := range good {
		if _, err := r.v.Verify(forge(t, r.prv, goodHeader(), with(goodClaims(), "sub", id, "dev", id))); err != nil {
			t.Errorf("id %q was refused: %v", id, err)
		}
		if _, err := r.s.Sign(id, id); err != nil {
			t.Errorf("Sign refused %q: %v", id, err)
		}
	}
	for _, id := range bad {
		if _, err := r.v.Verify(forge(t, r.prv, goodHeader(), with(goodClaims(), "sub", id))); !errors.Is(err, ErrClaims) {
			t.Errorf("user id %q, validly signed: %v", id, err)
		}
		if _, err := r.v.Verify(forge(t, r.prv, goodHeader(), with(goodClaims(), "dev", id))); !errors.Is(err, ErrClaims) {
			t.Errorf("device id %q, validly signed: %v", id, err)
		}
		if _, err := r.s.Sign(id, "d"); err == nil {
			t.Errorf("Sign made a token for user id %q", id)
		}
		if _, err := r.s.Sign("u", id); err == nil {
			t.Errorf("Sign made a token for device id %q", id)
		}
	}
}

// The public points of small order. Ed25519 verification in the standard library does
// not refuse a key that is one of them, and for such a key a signature of all zeros but
// one byte is valid for ANY message: whoever has it can forge a token for anyone.
func smallOrderKeys(t *testing.T) map[string]ed25519.PublicKey {
	t.Helper()
	enc := func(y *big.Int, sign byte) ed25519.PublicKey {
		b := make([]byte, 32)
		yb := y.Bytes() // big endian
		for i, v := range yb {
			b[len(yb)-1-i] = v
		}
		b[31] |= sign << 7
		return b
	}
	pm1 := new(big.Int).Sub(fieldP, big.NewInt(1))
	keys := map[string]ed25519.PublicKey{
		"the identity (order 1)":  enc(big.NewInt(1), 0),
		"order 2":                 enc(pm1, 0),
		"order 4":                 enc(big.NewInt(0), 0),
		"order 4, the other sign": enc(big.NewInt(0), 1),
		"all zeros":               make(ed25519.PublicKey, 32),
	}
	// A point of order 8: take a point of order 8*L and multiply it by L.
	for y := int64(2); y < 200; y++ {
		P, err := decodePoint(enc(big.NewInt(y), 0))
		if err != nil {
			continue
		}
		T := mulPoint(P, groupOrder)
		if !T.isIdentity() && !mulPoint(T, big.NewInt(4)).isIdentity() {
			keys["order 8"] = T.encode()
			return keys
		}
	}
	t.Fatal("no point of order 8 found: the test's own arithmetic is wrong")
	return nil
}

func TestPublicKeysOfSmallOrderAreRefusedEverywhereTheyCouldEnter(t *testing.T) {
	_, prv := keyFor("one")
	_ = prv
	good, _ := keyFor("one")
	for name, key := range smallOrderKeys(t) {
		if _, err := NewVerifier(VerifierOptions{Keys: map[string]ed25519.PublicKey{"k1": key}, Issuer: "i"}); err == nil {
			t.Errorf("NewVerifier accepted %s", name)
		}
		v, _ := NewVerifier(VerifierOptions{Keys: map[string]ed25519.PublicKey{"k1": good}, Issuer: "i"})
		if err := v.ReplaceKeys(map[string]ed25519.PublicKey{"k1": good, "k2": key}); err == nil {
			t.Errorf("ReplaceKeys accepted %s", name)
		}
		// A key set written by hand, as an operator would: ParseKeySet must refuse it
		// on its own account, not only because MarshalKeySet would not have written it.
		hand := `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + base64.RawURLEncoding.EncodeToString(good) +
			`"},{"kty":"OKP","crv":"Ed25519","kid":"bad","x":"` + base64.RawURLEncoding.EncodeToString(key) + `"}]}`
		if _, err := ParseKeySet([]byte(hand)); err == nil {
			t.Errorf("ParseKeySet accepted %s", name)
		}
		if _, err := MarshalKeySet(map[string]ed25519.PublicKey{"k1": good, "bad": key}); err == nil {
			t.Errorf("MarshalKeySet wrote %s", name)
		}
	}
	// What the key would have allowed, with the identity as the key.
	identity := smallOrderKeys(t)["the identity (order 1)"]
	clk := &clock{t0}
	if v, err := NewVerifier(VerifierOptions{Keys: map[string]ed25519.PublicKey{"k1": identity}, Issuer: "tiny-auth-ws", Now: clk.now}); err == nil {
		signing := b64([]byte(`{"alg":"EdDSA","kid":"k1"}`)) + "." + b64([]byte(`{"iss":"tiny-auth-ws","sub":"root","dev":"x","iat":`+itoa(t0.Unix())+`,"exp":`+itoa(t0.Add(time.Minute).Unix())+`}`))
		sig := make([]byte, 64)
		sig[0] = 1 // R = the identity, S = 0
		if id, err := v.Verify(signing + "." + b64(sig)); err == nil {
			t.Errorf("a forged token verified as %+v", id)
		}
	}
	// Honest keys, including the RFC's, are still fine; and an encoding that is not
	// canonical, or not on the curve, is not a key.
	rfc, _ := base64.RawURLEncoding.DecodeString("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
	for name, key := range map[string]ed25519.PublicKey{"test key": good, "RFC 8037": rfc} {
		if _, err := NewVerifier(VerifierOptions{Keys: map[string]ed25519.PublicKey{"k1": key}, Issuer: "i"}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	nonCanonical := make(ed25519.PublicKey, 32) // y = p, which is 0 written the long way
	nonCanonical[0] = 0xed
	for i := 1; i < 31; i++ {
		nonCanonical[i] = 0xff
	}
	nonCanonical[31] = 0x7f
	// A non-canonical encoding of a point that is NOT of small order: y written as y+p.
	// (The one above is the long way of writing an order-4 point, which is refused for
	// that anyway, so it would not show whether the encoding is checked at all.)
	var longWay ed25519.PublicKey
	for y := int64(2); y < 19 && longWay == nil; y++ {
		short := make(ed25519.PublicKey, 32)
		short[0] = byte(y)
		if P, err := decodePoint(short); err == nil && checkPublicKey(short) == nil {
			yp := new(big.Int).Add(big.NewInt(y), fieldP).Bytes() // y+p < 2^255 for y < 19
			longWay = make(ed25519.PublicKey, 32)
			for i, v := range yp {
				longWay[len(yp)-1-i] = v
			}
			if P.x.Bit(0) == 1 {
				longWay[31] |= 0x80
			}
		}
	}
	if longWay == nil {
		t.Fatal("no small y is the y of a good point: the test's own arithmetic is wrong")
	}
	offCurve := make(ed25519.PublicKey, 32)
	offCurve[0] = 2 // y = 2 is not the y of any point
	for name, key := range map[string]ed25519.PublicKey{"non-canonical (order 4)": nonCanonical, "non-canonical (a good point)": longWay, "off the curve": offCurve} {
		if _, err := NewVerifier(VerifierOptions{Keys: map[string]ed25519.PublicKey{"k1": key}, Issuer: "i"}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func itoa(n int64) string { return big.NewInt(n).String() }

// A key set is read as strictly as a token: encoding/json would take "KTY" for "kty",
// the last of two "kid"s, and a private key's "d" without a word.
func TestAKeySetIsReadStrictly(t *testing.T) {
	x, _ := keyFor("one")
	good := base64.RawURLEncoding.EncodeToString(x)
	ok := `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + good + `"}]}`
	if _, err := ParseKeySet([]byte(ok)); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, set := range map[string]string{
		"upper-case member names": `{"KEYS":[{"KTY":"OKP","CRV":"Ed25519","KID":"k1","X":"` + good + `"}]}`,
		"one upper-case name":     `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","X":"` + good + `"}]}`,
		"a private key":           `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + good + `","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}]}`,
		"a duplicate member":      `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","kid":"k2","x":"` + good + `"}]}`,
		"an unknown member":       `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + good + `","x5u":"https://evil.example"}]}`,
		"a number for the key id": `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":7,"x":"` + good + `"}]}`,
		"keys that is not a list": `{"keys":{"kty":"OKP"}}`,
		"a set that is a list":    `[]`,
		"trailing data":           ok + `{}`,
		"keys given twice":        `{"keys":[],"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + good + `"}]}`,
	} {
		if keys, err := ParseKeySet([]byte(set)); err == nil {
			t.Errorf("%s was accepted: %v", name, keys)
		}
	}
	// Unknown members of the SET (not of a key) are fine: that is how a set is extended.
	if _, err := ParseKeySet([]byte(`{"note":"hello","keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"` + good + `"}]}`)); err != nil {
		t.Errorf("an extra member of the set: %v", err)
	}
}

// Claims and header are read by exact name, once. Go's decoder would let "SUB" fill
// the field "sub", and the later of two "sub"s win.
func TestClaimsAndHeaderAreReadByExactNameAndOnce(t *testing.T) {
	r := newRig(t)
	raw := func(claims string) string { // signed, with the header as it should be
		return forge(t, r.prv, goodHeader(), claims)
	}
	base := func(extra string) string {
		return `{"iss":"tiny-auth-ws","dev":"laptop","iat":` + itoa(t0.Unix()) + `,"exp":` + itoa(t0.Add(time.Minute).Unix()) + `,` + extra + `}`
	}
	// A differently-cased name is a claim of no meaning here, whichever side of the real one it is on.
	for _, extra := range []string{`"SUB":"mallory","sub":"alice"`, `"sub":"alice","SUB":"mallory"`, `"sub":"alice","Sub":"mallory","sUb":"x"`} {
		id, err := r.v.Verify(raw(base(extra)))
		if err != nil || id.UserID != "alice" {
			t.Errorf("%s: %+v %v", extra, id, err)
		}
	}
	// Only a differently-cased name: there is no "sub".
	if _, err := r.v.Verify(raw(base(`"SUB":"alice"`))); !errors.Is(err, ErrClaims) {
		t.Errorf("only SUB: %v", err)
	}
	// A member that appears twice is not read at all.
	for _, extra := range []string{`"sub":"alice","sub":"mallory"`, `"sub":"alice","sub":"alice"`} {
		if _, err := r.v.Verify(raw(base(extra))); !errors.Is(err, ErrClaims) {
			t.Errorf("%s: %v", extra, err)
		}
	}
	if _, err := r.v.Verify(raw(`{"iss":"tiny-auth-ws","iss":"evil","sub":"a","dev":"d","iat":1,"exp":2}`)); !errors.Is(err, ErrClaims) {
		t.Errorf("a repeated issuer: %v", err)
	}
	if _, err := r.v.Verify(raw(base(`"sub":"alice"`) + ` {}`)); !errors.Is(err, ErrClaims) {
		t.Errorf("data after the claims: %v", err)
	}
	// The same for the header.
	for name, h := range map[string]string{
		"alg twice":         `{"alg":"none","alg":"EdDSA","kid":"k1"}`,
		"kid twice":         `{"alg":"EdDSA","kid":"k2","kid":"k1"}`,
		"an upper-case ALG": `{"ALG":"EdDSA","alg":"EdDSA","kid":"k1"}`,
	} {
		if _, err := r.v.Verify(forge(t, r.prv, h, goodClaims())); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A string where a number belongs, a float, an exponent.
	for _, exp := range []string{`"9999999999"`, `1794000060.5`, `1.79400006e9`, `true`, `null`, `[1]`} {
		c := `{"iss":"tiny-auth-ws","sub":"alice","dev":"laptop","iat":` + itoa(t0.Unix()) + `,"exp":` + exp + `}`
		if _, err := r.v.Verify(raw(c)); !errors.Is(err, ErrClaims) {
			t.Errorf("exp %s: %v", exp, err)
		}
	}
}

func TestErrorsDoNotRepeatWhatWasNotAuthenticated(t *testing.T) {
	r := newRig(t)
	h := `{"alg":"EdDSA","kid":"k1","bad\u000aname-from-the-attacker":1}`
	_, err := r.v.Verify(forge(t, r.prv, h, goodClaims()))
	if !errors.Is(err, ErrMalformed) || strings.Contains(err.Error(), "attacker") || strings.Contains(err.Error(), "bad") {
		t.Errorf("%v", err)
	}
	// Nor the key id, which anyone can choose.
	_, err = r.v.Verify(forge(t, r.prv, with(goodHeader(), "kid", "a-key-id-nobody-has"), goodClaims()))
	if !errors.Is(err, ErrUnknownKey) || strings.Contains(err.Error(), "nobody") {
		t.Errorf("%v", err)
	}
}

func TestTheValidityWindowIsExactToTheNanosecond(t *testing.T) {
	r := newRig(t) // a token valid [t0, t0+60s) and 5 s leeway either side
	tok := r.token()
	exp := t0.Add(time.Minute)
	for _, c := range []struct {
		now time.Time
		err error
	}{
		{exp.Add(DefaultLeeway).Add(-time.Nanosecond), nil},
		{exp.Add(DefaultLeeway), ErrExpired},
		{exp.Add(DefaultLeeway).Add(time.Nanosecond), ErrExpired},
		{t0.Add(-DefaultLeeway), nil},
		{t0.Add(-DefaultLeeway).Add(-time.Nanosecond), ErrNotYetValid},
	} {
		r.clk.t = c.now
		if _, err := r.v.Verify(tok); !errors.Is(err, c.err) && !(c.err == nil && err == nil) {
			t.Errorf("at %v: %v, want %v", c.now.Sub(t0), err, c.err)
		}
	}
	// Times at the ends of the integers are refused, not wrapped into a valid window.
	r.clk.t = t0
	for _, c := range []struct{ iat, exp int64 }{
		{1, 1<<63 - 1}, {-1 << 63, 1}, {-1 << 63, 1<<63 - 1}, {1<<63 - 1, 1<<63 - 1}, {1<<63 - 62135596800, 1<<63 - 1}, {1, 2}, {-5, -1}, {t0.Unix() + 1<<62, t0.Unix() + 1<<62 + 10},
	} {
		if id, err := r.v.Verify(forge(t, r.prv, goodHeader(), with(goodClaims(), "iat", c.iat, "exp", c.exp))); err == nil {
			t.Errorf("iat %d exp %d was accepted as %+v", c.iat, c.exp, id)
		}
	}
}

func TestOptionsHaveSaneBoundsAndAZeroVerifierFailsClosed(t *testing.T) {
	pub, _ := keyFor("one")
	keys := map[string]ed25519.PublicKey{"k1": pub}
	for name, o := range map[string]VerifierOptions{
		"a leeway of an hour":       {Keys: keys, Issuer: "i", Leeway: time.Hour},
		"a leeway of the largest":   {Keys: keys, Issuer: "i", Leeway: 1<<63 - 1},
		"a lifetime of a year":      {Keys: keys, Issuer: "i", MaxLifetime: 365 * 24 * time.Hour},
		"a lifetime of the largest": {Keys: keys, Issuer: "i", MaxLifetime: 1<<63 - 1},
	} {
		if _, err := NewVerifier(o); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for name, o := range map[string]VerifierOptions{
		"the largest leeway allowed":   {Keys: keys, Issuer: "i", Leeway: MaxLeeway},
		"the largest lifetime allowed": {Keys: keys, Issuer: "i", MaxLifetime: MaxAllowedLifetime},
		"no leeway, asked for":         {Keys: keys, Issuer: "i", Leeway: NoLeeway},
	} {
		if _, err := NewVerifier(o); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A Verifier that was not made by NewVerifier has no keys: it refuses, it does not panic.
	var zero Verifier
	if _, err := zero.Verify("a.b.c"); err == nil || !IsRejection(err) {
		t.Errorf("a zero Verifier: %v", err)
	}
	var nilV *Verifier
	if _, err := nilV.Verify("a.b.c"); err == nil || !IsRejection(err) {
		t.Errorf("a nil Verifier: %v", err)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set(DefaultHeader, "a.b.c")
	if _, err := zero.FromRequest(req, ""); err == nil {
		t.Error("FromRequest on a zero Verifier")
	}
	for name, v := range map[string]*Verifier{"zero": &zero, "nil": nilV} {
		reached := false
		h := Middleware(v, MiddlewareOptions{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 401 || reached {
			t.Errorf("the middleware over a %s Verifier: %d, reached %v", name, w.Code, reached)
		}
	}
}

// --- Copilot review of PR #1 ---------------------------------------------------------------------------

// Windows treats a device name as a device even as a folder name and even with an
// extension, so users/con/ or users/nul.txt/ would not be a user's folder there.
func TestWindowsDeviceNamesAreNotOrdinaryIds(t *testing.T) {
	r := newRig(t)
	reserved := []string{"con", "prn", "aux", "nul", "com0", "com1", "com5", "com9", "lpt0", "lpt1", "lpt5", "lpt9",
		"con.txt", "aux.x.y", "nul.json", "com1.log", "lpt9.a", "prn.", "con.a-b_c"}
	fine := []string{"console", "com", "com10", "lpt", "lpt10", "xcon", "a.con", "conx.txt", "auxiliary", "nulls", "com1a", "a-con", "con-1", "c0n"}
	for _, id := range reserved {
		if id == "prn." { // ends in a dot: refused already, for that
			continue
		}
		if _, err := r.s.Sign(id, "d"); err == nil {
			t.Errorf("Sign made a token for the device name %q", id)
		}
		if _, err := r.v.Verify(forge(t, r.prv, goodHeader(), with(goodClaims(), "sub", id))); !errors.Is(err, ErrClaims) {
			t.Errorf("user id %q, validly signed: %v", id, err)
		}
		if _, err := r.v.Verify(forge(t, r.prv, goodHeader(), with(goodClaims(), "dev", id))); !errors.Is(err, ErrClaims) {
			t.Errorf("device id %q, validly signed: %v", id, err)
		}
	}
	for _, id := range fine {
		if _, err := r.s.Sign(id, id); err != nil {
			t.Errorf("%q was refused: %v", id, err)
		}
	}
}

// ReplaceKeys is public. On a Verifier that NewVerifier did not make it used to
// succeed, leaving keys but no issuer and no clock: a token signed with a trusted key
// and with NO issuer then matched the empty issuer and reached a nil function.
func TestAVerifierNotMadeByNewVerifierCannotBeGivenKeys(t *testing.T) {
	pub, prv := keyFor("one")
	keys := map[string]ed25519.PublicKey{"k1": pub}
	tok := forge(t, prv, goodHeader(), with(goodClaims(), "iss", nil)) // signed by the key, no issuer
	var zero Verifier
	if err := zero.ReplaceKeys(keys); err == nil {
		t.Error("ReplaceKeys succeeded on a zero Verifier")
	}
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("a token reached a zero Verifier that had been given keys, and it panicked: %v", p)
			}
		}()
		if id, err := zero.Verify(tok); err == nil || !IsRejection(err) {
			t.Errorf("a zero Verifier that had been given keys: %+v %v", id, err)
		}
	}()
	var nilV *Verifier
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("ReplaceKeys on a nil Verifier panicked: %v", p)
			}
		}()
		if err := nilV.ReplaceKeys(keys); err == nil {
			t.Error("ReplaceKeys succeeded on a nil Verifier")
		}
	}()
	// And a real one still takes new keys.
	r := newRig(t)
	if err := r.v.ReplaceKeys(map[string]ed25519.PublicKey{"k1": r.pub}); err != nil {
		t.Errorf("ReplaceKeys on a verifier from NewVerifier: %v", err)
	}
}
