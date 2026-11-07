package tinyauth

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestASignedTokenVerifiesAndSaysWhoItIsFor(t *testing.T) {
	r := newRig(t)
	id, err := r.v.Verify(r.token())
	if err != nil {
		t.Fatal(err)
	}
	if id.UserID != "alice" || id.DeviceID != "laptop" || id.KeyID != "k1" || !id.IssuedAt.Equal(t0) || !id.Expires.Equal(t0.Add(time.Minute)) {
		t.Errorf("%+v", id)
	}
}

// Ed25519 as every other tool does it: the example in RFC 8037, appendix A.
func TestTheSignatureIsTheOneTheRFCSpecifies(t *testing.T) {
	seed, _ := base64.RawURLEncoding.DecodeString("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
	pub, _ := base64.RawURLEncoding.DecodeString("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
	prv := ed25519.NewKeyFromSeed(seed)
	if string(prv.Public().(ed25519.PublicKey)) != string(pub) {
		t.Fatal("the RFC's public key is not the one its private key makes: the vector in this test is wrong")
	}
	signing := "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"
	want := "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
	if got := b64(ed25519.Sign(prv, []byte(signing))); got != want {
		t.Errorf("signature %s, RFC 8037 says %s", got, want)
	}
}

// Change any one bit anywhere in a token, or cut it anywhere: it is refused, and the
// refusal is one of the reasons and not a crash.
func TestNoChangeToATokenIsAccepted(t *testing.T) {
	r := newRig(t)
	tok := r.token()
	for i := 0; i < len(tok); i++ {
		for bit := 0; bit < 8; bit++ {
			b := []byte(tok)
			b[i] ^= 1 << bit
			if string(b) == tok {
				continue
			}
			if id, err := r.v.Verify(string(b)); err == nil {
				t.Fatalf("byte %d bit %d changed, and %+v was accepted", i, bit, id)
			} else if !IsRejection(err) {
				t.Fatalf("byte %d bit %d: %v is not a rejection", i, bit, err)
			}
		}
	}
	for n := 0; n < len(tok); n++ {
		if _, err := r.v.Verify(tok[:n]); err == nil {
			t.Fatalf("a token cut at %d bytes was accepted", n)
		}
	}
	if _, err := r.v.Verify(tok + "x"); err == nil {
		t.Error("a token with a byte added was accepted")
	}
}

func TestAClaimSetFromAnotherTokenDoesNotCarryOver(t *testing.T) {
	r := newRig(t)
	mine := strings.Split(r.token(), ".")
	other, _ := r.s.Sign("bob", "phone")
	theirs := strings.Split(other, ".")
	// bob's claims under alice's signature
	if _, err := r.v.Verify(mine[0] + "." + theirs[1] + "." + mine[2]); !errors.Is(err, ErrSignature) {
		t.Errorf("%v", err)
	}
}

func TestATokenSignedByAnotherKeyIsRefusedWhateverItClaims(t *testing.T) {
	r := newRig(t)
	_, other := keyFor("two")
	// the right key id, the wrong key
	if _, err := r.v.Verify(forge(t, other, goodHeader(), goodClaims())); !errors.Is(err, ErrSignature) {
		t.Errorf("%v", err)
	}
	// a key id nobody has
	if _, err := r.v.Verify(forge(t, other, with(goodHeader(), "kid", "k2"), goodClaims())); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("%v", err)
	}
}

func TestATokenIsValidForItsLifeAndALeewayEitherSide(t *testing.T) {
	r := newRig(t)
	tok := r.token() // valid [t0, t0+60s), with 5 s leeway either side
	for off, ok := range map[time.Duration]bool{
		0: true, 59 * time.Second: true, 64*time.Second + 900*time.Millisecond: true,
		65 * time.Second: false, 5 * time.Minute: false, 24 * time.Hour: false,
		-4 * time.Second: true, -5 * time.Second: true, -5*time.Second - time.Second: false, -time.Hour: false,
	} {
		r.clk.t = t0.Add(off)
		_, err := r.v.Verify(tok)
		switch {
		case ok && err != nil:
			t.Errorf("at %v: %v", off, err)
		case !ok && off > 0 && !errors.Is(err, ErrExpired):
			t.Errorf("at %v: %v, want expired", off, err)
		case !ok && off < 0 && !errors.Is(err, ErrNotYetValid):
			t.Errorf("at %v: %v, want not yet valid", off, err)
		}
	}
}

func TestLeewayCanBeTurnedOffAndTheClockIsInjected(t *testing.T) {
	pub, prv := keyFor("one")
	clk := &clock{t0}
	s, _ := NewSigner(SignerOptions{KeyID: "k1", Issuer: "i", Key: prv, Now: clk.now})
	v, err := NewVerifier(VerifierOptions{Keys: map[string]ed25519.PublicKey{"k1": pub}, Issuer: "i", Leeway: -1, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := s.Sign("alice", "d")
	clk.t = t0.Add(59*time.Second + 900*time.Millisecond)
	if _, err := v.Verify(tok); err != nil {
		t.Errorf("%v", err)
	}
	clk.t = t0.Add(60 * time.Second)
	if _, err := v.Verify(tok); !errors.Is(err, ErrExpired) {
		t.Errorf("with no leeway a token expires at its expiry: %v", err)
	}
	clk.t = t0.Add(-time.Second)
	if _, err := v.Verify(tok); !errors.Is(err, ErrNotYetValid) {
		t.Errorf("with no leeway a token from the future is refused: %v", err)
	}
}

func TestATokenValidForTooLongIsRefusedWhateverTheIssuerSays(t *testing.T) {
	r := newRig(t)
	long, _ := NewSigner(SignerOptions{KeyID: "k1", Issuer: "tiny-auth-ws", Key: r.prv, Lifetime: time.Hour, Now: r.clk.now})
	tok, err := long.Sign("alice", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.v.Verify(tok); !errors.Is(err, ErrLifetime) {
		t.Errorf("an hour: %v", err)
	}
	// Up to the limit is fine, and the limit can be set.
	okSigner, _ := NewSigner(SignerOptions{KeyID: "k1", Issuer: "tiny-auth-ws", Key: r.prv, Lifetime: DefaultMaxLifetime, Now: r.clk.now})
	tok, _ = okSigner.Sign("alice", "laptop")
	if _, err := r.v.Verify(tok); err != nil {
		t.Errorf("exactly the limit: %v", err)
	}
	// The limit can be raised, to the most a verifier may be configured with (an hour,
	// inclusive); the hour-long token above is exactly that.
	wide, err := NewVerifier(VerifierOptions{Keys: map[string]ed25519.PublicKey{"k1": r.pub}, Issuer: "tiny-auth-ws", MaxLifetime: MaxAllowedLifetime, Now: r.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	tok, _ = long.Sign("alice", "laptop")
	if _, err := wide.Verify(tok); err != nil {
		t.Errorf("a verifier that allows an hour: %v", err)
	}
	// An expiry before the issue time, or at it.
	for _, exp := range []int64{t0.Unix(), t0.Unix() - 10} {
		if _, err := r.v.Verify(forge(t, r.prv, goodHeader(), with(goodClaims(), "exp", exp))); !errors.Is(err, ErrLifetime) {
			t.Errorf("exp %d: %v", exp, err)
		}
	}
}

func TestOnlyEdDSAIsAcceptedWhateverTheHeaderAsks(t *testing.T) {
	r := newRig(t)
	for name, tok := range map[string]string{
		"none, empty signature": b64([]byte(`{"alg":"none","kid":"k1"}`)) + "." + b64([]byte(`{}`)) + ".",
		"lowercase":             forge(t, r.prv, with(goodHeader(), "alg", "eddsa"), goodClaims()),
		"ES256":                 forge(t, r.prv, with(goodHeader(), "alg", "ES256"), goodClaims()),
		"RS256":                 forge(t, r.prv, with(goodHeader(), "alg", "RS256"), goodClaims()),
		"number":                forge(t, r.prv, with(goodHeader(), "alg", 7), goodClaims()),
	} {
		if _, err := r.v.Verify(tok); err == nil || !IsRejection(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The classic: HS256 with the PUBLIC key as the shared secret.
	signing := b64([]byte(`{"alg":"HS256","kid":"k1"}`)) + "." + b64([]byte(`{"iss":"tiny-auth-ws","sub":"root","dev":"x","iat":1794000000,"exp":1794000060}`))
	if _, err := r.v.Verify(signing + "." + hs256(r.pub, signing)); !errors.Is(err, ErrAlgorithm) {
		t.Errorf("algorithm confusion: %v", err)
	}
}

func TestAHeaderThatAsksForAnythingElseIsRefused(t *testing.T) {
	r := newRig(t)
	for name, h := range map[string]map[string]any{
		"an embedded key":     with(goodHeader(), "jwk", map[string]any{"kty": "OKP"}),
		"a key url":           with(goodHeader(), "jku", "https://evil.example/keys"),
		"a certificate chain": with(goodHeader(), "x5c", []string{"AAAA"}),
		"critical":            with(goodHeader(), "crit", []string{"exp"}),
		"no key id":           with(goodHeader(), "kid", nil),
		"an empty key id":     with(goodHeader(), "kid", ""),
		"no alg":              with(goodHeader(), "alg", nil),
	} {
		if _, err := r.v.Verify(forge(t, r.prv, h, goodClaims())); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, raw := range map[string]string{"an array": `[]`, "null": `null`, "a string": `"EdDSA"`, "not JSON": `{alg`} {
		if _, err := r.v.Verify(forge(t, r.prv, raw, goodClaims())); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClaimsAreCheckedAfterAGoodSignatureToo(t *testing.T) {
	r := newRig(t)
	cases := map[string]struct {
		claims map[string]any
		want   error
	}{
		"another issuer":          {with(goodClaims(), "iss", "evil"), ErrIssuer},
		"no issuer":               {with(goodClaims(), "iss", nil), ErrIssuer},
		"no user":                 {with(goodClaims(), "sub", nil), ErrClaims},
		"an empty user":           {with(goodClaims(), "sub", ""), ErrClaims},
		"no device":               {with(goodClaims(), "dev", nil), ErrClaims},
		"a control character":     {with(goodClaims(), "sub", "al\x00ice"), ErrClaims},
		"a newline":               {with(goodClaims(), "dev", "lap\ntop"), ErrClaims},
		"too long a user":         {with(goodClaims(), "sub", strings.Repeat("a", maxIDBytes+1)), ErrClaims},
		"a user that is a number": {with(goodClaims(), "sub", 7), ErrClaims},
		"no issued-at":            {with(goodClaims(), "iat", nil), ErrClaims},
		"a zero expiry":           {with(goodClaims(), "exp", 0), ErrClaims},
		"a negative expiry":       {with(goodClaims(), "exp", -5), ErrClaims},
		"a string expiry":         {with(goodClaims(), "exp", "soon"), ErrClaims},
	}
	for name, c := range cases {
		if _, err := r.v.Verify(forge(t, r.prv, goodHeader(), c.claims)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	for name, raw := range map[string]string{"an array": `[1]`, "not JSON": `{iss`} {
		if _, err := r.v.Verify(forge(t, r.prv, goodHeader(), raw)); !errors.Is(err, ErrClaims) {
			t.Errorf("claims %s: %v", name, err)
		}
	}
	// Whatever the reason, these are refused: null has no issuer, and an empty part is no part.
	for name, raw := range map[string]string{"null": `null`, "empty": ``} {
		if _, err := r.v.Verify(forge(t, r.prv, goodHeader(), raw)); err == nil || !IsRejection(err) {
			t.Errorf("claims %s: %v", name, err)
		}
	}
	// What is in the claims and means nothing here is ignored, not refused: a newer
	// issuer can add to a token without breaking the services behind it.
	if _, err := r.v.Verify(forge(t, r.prv, goodHeader(), with(goodClaims(), "email", "a@b.c", "roles", []string{"x"}))); err != nil {
		t.Errorf("extra claims: %v", err)
	}
}

// The signature is checked before the claims are looked at: nothing in a token that
// is not authenticated is used for anything, not even to say what is wrong with it.
func TestTheSignatureIsCheckedBeforeAnythingElse(t *testing.T) {
	r := newRig(t)
	_, other := keyFor("two")
	expired := with(goodClaims(), "iat", t0.Add(-time.Hour).Unix(), "exp", t0.Add(-time.Hour+time.Minute).Unix())
	for name, claims := range map[string]any{"expired": expired, "another issuer": with(goodClaims(), "iss", "evil"), "no user": with(goodClaims(), "sub", nil), "not JSON": `{garbage`} {
		if _, err := r.v.Verify(forge(t, other, goodHeader(), claims)); !errors.Is(err, ErrSignature) {
			t.Errorf("%s, badly signed: %v (it must be the signature)", name, err)
		}
	}
}

func TestMalformedTokensAreRefused(t *testing.T) {
	r := newRig(t)
	good := r.token()
	p := strings.Split(good, ".")
	big := strings.Repeat("a", maxTokenBytes)
	for name, tok := range map[string]string{
		"empty":              "",
		"one part":           p[0],
		"two parts":          p[0] + "." + p[1],
		"four parts":         good + ".AAAA",
		"an empty part":      p[0] + ".." + p[2],
		"a leading space":    " " + good,
		"a trailing space":   good + " ",
		"a trailing newline": good + "\n",
		"a newline inside":   p[0][:5] + "\n" + p[0][5:] + "." + p[1] + "." + p[2],
		"padding":            p[0] + "=." + p[1] + "." + p[2],
		"standard base64":    strings.ReplaceAll(good, "-", "+") + "+",
		"not ASCII":          "é." + p[1] + "." + p[2],
		"too long":           big + "." + big + "." + big,
		"dots":               "...",
		"short signature":    p[0] + "." + p[1] + "." + p[2][:len(p[2])-4],
	} {
		_, err := r.v.Verify(tok)
		if err == nil || !IsRejection(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := r.v.Verify(""); !errors.Is(err, ErrMissing) {
		t.Errorf("%v", err)
	}
	// A signature of the wrong length is a bad signature, not a panic.
	for _, n := range []int{0, 1, 63, 65, 128} {
		tok := p[0] + "." + p[1] + "." + b64(make([]byte, n))
		if n == 0 {
			continue
		}
		if _, err := r.v.Verify(tok); !errors.Is(err, ErrSignature) {
			t.Errorf("a %d-byte signature: %v", n, err)
		}
	}
}

func TestKeysCanBeRotatedWithoutARestart(t *testing.T) {
	r := newRig(t)
	pub2, prv2 := keyFor("two")
	s2, _ := NewSigner(SignerOptions{KeyID: "k2", Issuer: "tiny-auth-ws", Key: prv2, Now: r.clk.now})
	old, new2 := r.token(), ""
	new2, _ = s2.Sign("alice", "laptop")

	if _, err := r.v.Verify(new2); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("before the new key is added: %v", err)
	}
	// Add the new key: both work, so tokens in flight survive the change.
	if err := r.v.ReplaceKeys(map[string]ed25519.PublicKey{"k1": r.pub, "k2": pub2}); err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"old": old, "new": new2} {
		if _, err := r.v.Verify(tok); err != nil {
			t.Errorf("%s key after adding the new one: %v", name, err)
		}
	}
	// Remove the old one: its tokens stop at once.
	if err := r.v.ReplaceKeys(map[string]ed25519.PublicKey{"k2": pub2}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.v.Verify(old); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("a removed key still verifies: %v", err)
	}
	if id, err := r.v.Verify(new2); err != nil || id.KeyID != "k2" {
		t.Errorf("%+v %v", id, err)
	}
	// A bad replacement changes nothing.
	for name, keys := range map[string]map[string]ed25519.PublicKey{
		"none": {}, "nil": nil, "a short key": {"k3": make(ed25519.PublicKey, 5)}, "a bad id": {"a b": pub2}, "an empty id": {"": pub2},
	} {
		if err := r.v.ReplaceKeys(keys); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := r.v.Verify(new2); err != nil {
		t.Errorf("a refused replacement changed the keys: %v", err)
	}
}

func TestAVerifierIsNotAffectedByChangesToTheKeysItWasGiven(t *testing.T) {
	pub, prv := keyFor("one")
	keys := map[string]ed25519.PublicKey{"k1": append(ed25519.PublicKey(nil), pub...)}
	clk := &clock{t0}
	v, _ := NewVerifier(VerifierOptions{Keys: keys, Issuer: "i", Now: clk.now})
	s, _ := NewSigner(SignerOptions{KeyID: "k1", Issuer: "i", Key: prv, Now: clk.now})
	tok, _ := s.Sign("alice", "d")
	keys["k1"][0] ^= 0xff // the caller's copy is damaged
	delete(keys, "k1")
	if _, err := v.Verify(tok); err != nil {
		t.Errorf("%v", err)
	}
}

func TestVerifyingWhileKeysAreReplacedIsSafe(t *testing.T) {
	r := newRig(t)
	pub2, _ := keyFor("two")
	tok := r.token()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if _, err := r.v.Verify(tok); err != nil {
						t.Error(err)
						return
					}
				}
			}
		}()
	}
	for i := 0; i < 200; i++ {
		if err := r.v.ReplaceKeys(map[string]ed25519.PublicKey{"k1": r.pub, "k2": pub2}); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestSignerAndVerifierRefuseOptionsTheyCannotWorkWith(t *testing.T) {
	pub, prv := keyFor("one")
	good := SignerOptions{KeyID: "k1", Issuer: "i", Key: prv}
	if _, err := NewSigner(good); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*SignerOptions){
		"no key id": func(o *SignerOptions) { o.KeyID = "" }, "a key id with a space": func(o *SignerOptions) { o.KeyID = "a b" },
		"no issuer": func(o *SignerOptions) { o.Issuer = "" }, "no key": func(o *SignerOptions) { o.Key = nil },
		"a short key": func(o *SignerOptions) { o.Key = make(ed25519.PrivateKey, 10) }, "a negative lifetime": func(o *SignerOptions) { o.Lifetime = -1 },
	} {
		o := good
		mut(&o)
		if _, err := NewSigner(o); err == nil {
			t.Errorf("signer, %s", name)
		}
	}
	s, _ := NewSigner(good)
	for name, ids := range map[string][2]string{"no user": {"", "d"}, "no device": {"u", ""}, "a control character": {"u\x01", "d"}, "too long": {strings.Repeat("a", 300), "d"}} {
		if _, err := s.Sign(ids[0], ids[1]); err == nil {
			t.Errorf("Sign with %s", name)
		}
	}
	vgood := VerifierOptions{Keys: map[string]ed25519.PublicKey{"k1": pub}, Issuer: "i"}
	if _, err := NewVerifier(vgood); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*VerifierOptions){
		"no issuer": func(o *VerifierOptions) { o.Issuer = "" }, "no keys": func(o *VerifierOptions) { o.Keys = nil },
		"a negative longest lifetime": func(o *VerifierOptions) { o.MaxLifetime = -1 },
	} {
		o := vgood
		mut(&o)
		if _, err := NewVerifier(o); err == nil {
			t.Errorf("verifier, %s", name)
		}
	}
}

func TestATokenIsAboutAMinuteAndSmall(t *testing.T) {
	r := newRig(t)
	tok := r.token()
	id, _ := r.v.Verify(tok)
	if got := id.Expires.Sub(id.IssuedAt); got != time.Minute {
		t.Errorf("lifetime %v", got)
	}
	if len(tok) > 400 {
		t.Errorf("a token of %d bytes is big for a header on every request", len(tok))
	}
}

func FuzzVerifyNeverPanicsAndNeverAcceptsWhatWasNotSigned(f *testing.F) {
	r := newRig(&testing.T{})
	good := r.token()
	for _, s := range []string{"", ".", "..", good, good + "x", good[:len(good)-1], "a.b.c", strings.Repeat(".", 50)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, tok string) {
		id, err := r.v.Verify(tok)
		if err == nil && tok != good {
			t.Fatalf("%q was accepted as %+v", tok, id)
		}
	})
}

// The length limit is for a token that would otherwise pass: validly signed, with
// extra claims that make it large. (A big pile of junk is refused whatever the limit.)
func TestAProperlySignedTokenThatIsTooBigIsRefused(t *testing.T) {
	r := newRig(t)
	small := forge(t, r.prv, goodHeader(), with(goodClaims(), "pad", strings.Repeat("a", 2000)))
	if len(small) >= maxTokenBytes {
		t.Fatalf("the control token is %d bytes, over the limit", len(small))
	}
	if _, err := r.v.Verify(small); err != nil {
		t.Errorf("a signed token under the limit: %v", err)
	}
	big := forge(t, r.prv, goodHeader(), with(goodClaims(), "pad", strings.Repeat("a", maxTokenBytes)))
	if _, err := r.v.Verify(big); !errors.Is(err, ErrMalformed) {
		t.Errorf("a signed token of %d bytes: %v", len(big), err)
	}
}
