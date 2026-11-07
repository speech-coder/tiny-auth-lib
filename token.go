package tinyauth

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"
)

// Why a token was refused. A caller answers every one of them the same way (the
// request is unauthenticated, and the client is told no more than that); the
// difference is for logs and tests. Test with errors.Is.
var (
	ErrMissing     = errors.New("tinyauth: no token")
	ErrMalformed   = errors.New("tinyauth: token is malformed")
	ErrAlgorithm   = errors.New("tinyauth: token algorithm is not EdDSA")
	ErrUnknownKey  = errors.New("tinyauth: token is signed by a key this verifier does not know")
	ErrSignature   = errors.New("tinyauth: token signature is not valid")
	ErrIssuer      = errors.New("tinyauth: token is from another issuer")
	ErrClaims      = errors.New("tinyauth: token claims are not valid")
	ErrExpired     = errors.New("tinyauth: token has expired")
	ErrNotYetValid = errors.New("tinyauth: token is not valid yet")
	ErrLifetime    = errors.New("tinyauth: token is valid for longer than a token may be")

	// ErrNoKeys: the verifier has no keys (it was not made by NewVerifier). It refuses
	// everything, which is the right thing for one that cannot verify anything.
	ErrNoKeys = errors.New("tinyauth: verifier is not configured (not made by NewVerifier, or no keys)")
)

// Defaults.
const (
	// DefaultLifetime is how long a token Signer makes is valid: about a minute.
	DefaultLifetime = time.Minute

	// DefaultLeeway is how much clock difference between the signer's machine and
	// the verifier's is forgiven, at both ends of a token's life.
	DefaultLeeway = 5 * time.Second

	// DefaultMaxLifetime is the longest a token may be valid for, exp minus iat. A
	// verifier refuses anything longer, so an issuer that is misconfigured, or a
	// key that is stolen, cannot make a token that lasts for days.
	DefaultMaxLifetime = 5 * time.Minute

	// NoLeeway, as VerifierOptions.Leeway, asks for none at all (zero means the default).
	NoLeeway time.Duration = -1

	// MaxLeeway and MaxAllowedLifetime bound what a verifier may be configured with. A
	// leeway of an hour, or a lifetime of a year, is a way to silently undo the point of
	// a token that lives a minute, so it is an error and not an option.
	MaxLeeway          = time.Minute
	MaxAllowedLifetime = time.Hour

	// maxTokenBytes bounds what is decoded. A token is about 250 bytes.
	maxTokenBytes = 4096

	// maxIDBytes bounds a user id and a device id.
	maxIDBytes = 128

	algorithm = "EdDSA"
)

// Identity is who a verified token says is calling.
type Identity struct {
	UserID   string
	DeviceID string

	// IssuedAt and Expires are the token's, and KeyID names the key that signed it
	// (useful in a log when keys are being rotated).
	IssuedAt time.Time
	Expires  time.Time
	KeyID    string
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ,omitempty"`
}

type claims struct {
	Issuer  string `json:"iss"`
	Subject string `json:"sub"`
	Device  string `json:"dev"`
	Issued  int64  `json:"iat"`
	Expires int64  `json:"exp"`
}

// --- signing ------------------------------------------------------------------------------------------

// SignerOptions configure a Signer.
type SignerOptions struct {
	// KeyID names the key; verifiers find the public half by it. Required.
	KeyID string
	// Issuer is put in every token and checked by verifiers. Required.
	Issuer string
	// Key is the Ed25519 private key. Required.
	Key ed25519.PrivateKey
	// Lifetime is how long a token is valid. Default DefaultLifetime.
	Lifetime time.Duration
	// Now is the clock. Default time.Now.
	Now func() time.Time
}

// Signer makes tokens. tiny-auth-ws uses it to hand identity to the proxy; tests
// use it to be a logged-in user.
type Signer struct {
	kid, issuer string
	key         ed25519.PrivateKey
	lifetime    time.Duration
	now         func() time.Time
}

// NewSigner checks the options and returns a Signer.
func NewSigner(o SignerOptions) (*Signer, error) {
	switch {
	case o.KeyID == "" || !validKeyID(o.KeyID):
		return nil, errors.New("tinyauth: a signer needs a key id of letters, digits and - . _")
	case o.Issuer == "":
		return nil, errors.New("tinyauth: a signer needs an issuer")
	case len(o.Key) != ed25519.PrivateKeySize:
		return nil, errors.New("tinyauth: a signer needs an Ed25519 private key")
	case o.Lifetime < 0:
		return nil, errors.New("tinyauth: a token lifetime cannot be negative")
	}
	s := &Signer{kid: o.KeyID, issuer: o.Issuer, key: o.Key, lifetime: o.Lifetime, now: o.Now}
	if s.lifetime == 0 {
		s.lifetime = DefaultLifetime
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s, nil
}

// Sign makes a token for a user on a device.
func (s *Signer) Sign(userID, deviceID string) (string, error) {
	if err := validID(userID); err != nil {
		return "", fmt.Errorf("tinyauth: user id: %w", err)
	}
	if err := validID(deviceID); err != nil {
		return "", fmt.Errorf("tinyauth: device id: %w", err)
	}
	now := s.now()
	h, err := json.Marshal(header{Alg: algorithm, Kid: s.kid, Typ: "JWT"})
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims{Issuer: s.issuer, Subject: userID, Device: deviceID, Issued: now.Unix(), Expires: now.Add(s.lifetime).Unix()})
	if err != nil {
		return "", err
	}
	signing := b64(h) + "." + b64(c)
	return signing + "." + b64(ed25519.Sign(s.key, []byte(signing))), nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// --- verifying ----------------------------------------------------------------------------------------

// VerifierOptions configure a Verifier.
type VerifierOptions struct {
	// Keys maps a key id to the public key that verifies tokens signed with it. More
	// than one is what makes rotation possible: add the new key, wait for tokens
	// signed with the old one to expire (a minute), remove it. Required.
	Keys map[string]ed25519.PublicKey

	// Issuer is the issuer a token must name. Required.
	Issuer string

	// Leeway is the clock difference forgiven at both ends of a token's life.
	// Zero means DefaultLeeway; negative means none.
	Leeway time.Duration

	// MaxLifetime is the longest exp minus iat accepted. Zero means
	// DefaultMaxLifetime.
	MaxLifetime time.Duration

	// Now is the clock. Default time.Now.
	Now func() time.Time
}

// Verifier checks tokens. It is safe for concurrent use.
type Verifier struct {
	keys        atomic.Pointer[map[string]ed25519.PublicKey]
	issuer      string
	leeway      time.Duration
	maxLifetime time.Duration
	now         func() time.Time
}

// NewVerifier checks the options and returns a Verifier.
func NewVerifier(o VerifierOptions) (*Verifier, error) {
	if o.Issuer == "" {
		return nil, errors.New("tinyauth: a verifier needs the issuer it expects")
	}
	v := &Verifier{issuer: o.Issuer, leeway: o.Leeway, maxLifetime: o.MaxLifetime, now: o.Now}
	switch {
	case v.leeway == 0:
		v.leeway = DefaultLeeway
	case v.leeway < 0:
		v.leeway = 0
	case v.leeway > MaxLeeway:
		return nil, fmt.Errorf("tinyauth: a leeway over %v would undo the point of a short-lived token", MaxLeeway)
	}
	if v.maxLifetime == 0 {
		v.maxLifetime = DefaultMaxLifetime
	}
	if v.maxLifetime < 0 {
		return nil, errors.New("tinyauth: the longest lifetime cannot be negative")
	}
	if v.maxLifetime > MaxAllowedLifetime {
		return nil, fmt.Errorf("tinyauth: a token lifetime over %v would undo the point of a short-lived token", MaxAllowedLifetime)
	}
	if v.now == nil {
		v.now = time.Now
	}
	if err := v.replaceKeys(o.Keys); err != nil {
		return nil, err
	}
	return v, nil
}

// made says whether v came from NewVerifier: the issuer is required there, so a
// Verifier that has one has everything else (a clock, the bounds, keys) set too.
func (v *Verifier) made() bool { return v != nil && v.issuer != "" }

// ReplaceKeys swaps the set of keys, for rotation without a restart. The new set
// must be usable: at least one key, each of the right size and with a valid id, none
// of small order. On an error the old set stays. It is for a Verifier made by
// NewVerifier: on a zero one, or a nil one, it is an error, because keys alone would
// leave it without an issuer or a clock.
func (v *Verifier) ReplaceKeys(keys map[string]ed25519.PublicKey) error {
	if !v.made() {
		return errors.New("tinyauth: a verifier takes keys only if NewVerifier made it")
	}
	return v.replaceKeys(keys)
}

func (v *Verifier) replaceKeys(keys map[string]ed25519.PublicKey) error {
	if len(keys) == 0 {
		return errors.New("tinyauth: a verifier needs at least one key")
	}
	own := make(map[string]ed25519.PublicKey, len(keys))
	for kid, k := range keys {
		if !validKeyID(kid) {
			return fmt.Errorf("tinyauth: key id %q is not letters, digits and - . _", kid)
		}
		if len(k) != ed25519.PublicKeySize {
			return fmt.Errorf("tinyauth: key %q is not an Ed25519 public key", kid)
		}
		if err := checkPublicKey(k); err != nil {
			return fmt.Errorf("tinyauth: key %q cannot be used: %v", kid, err)
		}
		own[kid] = append(ed25519.PublicKey(nil), k...)
	}
	v.keys.Store(&own)
	return nil
}

// Verify checks a token and says who it is for. Every failure is one of the Err
// values above and no identity comes with it.
func (v *Verifier) Verify(token string) (Identity, error) {
	if token == "" {
		return Identity{}, ErrMissing
	}
	// A Verifier that was not made by NewVerifier has no keys. It refuses, as
	// something that cannot verify must; it does not panic.
	var keys map[string]ed25519.PublicKey
	if v.made() {
		if p := v.keys.Load(); p != nil {
			keys = *p
		}
	}
	if len(keys) == 0 {
		return Identity{}, ErrNoKeys
	}
	if len(token) > maxTokenBytes {
		return Identity{}, fmt.Errorf("%w: too long", ErrMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Identity{}, fmt.Errorf("%w: not three parts", ErrMalformed)
	}
	rawHeader, err := segment(parts[0])
	if err != nil {
		return Identity{}, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	h, err := parseHeader(rawHeader)
	if err != nil {
		return Identity{}, err
	}
	if h.Alg != algorithm {
		return Identity{}, ErrAlgorithm
	}
	key, ok := keys[h.Kid]
	if !ok {
		return Identity{}, ErrUnknownKey
	}
	sig, err := segment(parts[2])
	if err != nil {
		return Identity{}, fmt.Errorf("%w: signature: %v", ErrMalformed, err)
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return Identity{}, ErrSignature
	}

	// Only now is anything in the claims believed.
	rawClaims, err := segment(parts[1])
	if err != nil {
		return Identity{}, fmt.Errorf("%w: claims: %v", ErrMalformed, err)
	}
	c, err := parseClaims(rawClaims)
	if err != nil {
		return Identity{}, err
	}
	if c.Issuer != v.issuer {
		return Identity{}, ErrIssuer
	}
	if err := validID(c.Subject); err != nil {
		return Identity{}, fmt.Errorf("%w: user id: %v", ErrClaims, err)
	}
	if err := validID(c.Device); err != nil {
		return Identity{}, fmt.Errorf("%w: device id: %v", ErrClaims, err)
	}
	if c.Issued <= 0 || c.Expires <= 0 {
		return Identity{}, fmt.Errorf("%w: no issued-at or expiry", ErrClaims)
	}
	issued, expires := time.Unix(c.Issued, 0), time.Unix(c.Expires, 0)
	if life := expires.Sub(issued); life <= 0 || life > v.maxLifetime {
		return Identity{}, ErrLifetime
	}
	now := v.now() // set by NewVerifier; a Verifier that was not made by it has no keys and never gets here
	switch {
	case !now.Before(expires.Add(v.leeway)):
		return Identity{}, ErrExpired
	case now.Add(v.leeway).Before(issued):
		return Identity{}, ErrNotYetValid
	}
	return Identity{UserID: c.Subject, DeviceID: c.Device, IssuedAt: issued, Expires: expires, KeyID: h.Kid}, nil
}

// parseHeader reads the header strictly: alg, kid and typ, and nothing else. A
// header that names more (jwk, jku, crit, x5u...) is asking the verifier to do
// something this one does not, and is refused rather than half understood.
//
// "Strictly" includes how the JSON is read. encoding/json would match "ALG" to the
// field "alg" and let the later of two "alg"s win; here a name is matched exactly,
// and a name that appears twice is refused.
func parseHeader(raw []byte) (header, error) {
	fields, err := strictObject(raw)
	if err != nil {
		return header{}, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	var h header
	for name, value := range fields {
		var target *string
		switch name {
		case "alg":
			target = &h.Alg
		case "kid":
			target = &h.Kid
		case "typ":
			target = &h.Typ
		default:
			// Not the name: it is unauthenticated, and chosen by whoever sent the token.
			return header{}, fmt.Errorf("%w: header has a member that is not allowed", ErrMalformed)
		}
		if err := json.Unmarshal(value, target); err != nil {
			return header{}, fmt.Errorf("%w: header member is not a string", ErrMalformed)
		}
	}
	if h.Alg == "" {
		return header{}, fmt.Errorf("%w: header has no alg", ErrMalformed)
	}
	if h.Kid == "" {
		return header{}, fmt.Errorf("%w: header has no kid", ErrMalformed)
	}
	return h, nil
}

// segment decodes one base64url part, strictly: no padding, nothing outside the
// alphabet (Go's decoder would skip a newline), no stray bits.
func segment(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, errors.New("not base64url")
		}
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// validID says whether s can be a user id or a device id. A user id becomes a folder
// name downstream (users/<id>/), and this library is the trust boundary, so an id is
// accepted only if it is safe as ONE path segment on any system: lowercase ASCII
// letters and digits with . _ - inside, beginning and ending with a letter or digit,
// at most 128 bytes, and not a Windows device name (con, prn, aux, nul, com0-9,
// lpt0-9), which Windows treats as a device even as a folder name and with an
// extension. That rules out "..", a slash, a backslash, a space, anything that reads
// backwards or lies about its length (bidi and line separators, C1 controls), every
// non-ASCII lookalike, and "Alice" for "alice", which would be two people on a
// case-insensitive disk. Whatever issues ids must issue ones of this form (a UUID is);
// an id from elsewhere has to be mapped to one first.
func validID(s string) error {
	switch {
	case s == "":
		return errors.New("empty")
	case len(s) > maxIDBytes:
		return errors.New("too long")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		edge := c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		switch {
		case edge:
		case (c == '.' || c == '_' || c == '-') && i > 0 && i < len(s)-1:
		default:
			return errors.New("not lowercase letters and digits with . _ - inside")
		}
	}
	// A device name is one whatever follows its first dot ("con.txt" is the console).
	base, _, _ := strings.Cut(s, ".")
	if reservedNames[base] {
		return errors.New("a Windows device name")
	}
	return nil
}

// reservedNames are the names Windows reserves for devices, in the lowercase an id
// is in. (CONIN$ and CONOUT$ have a character an id cannot.)
var reservedNames = func() map[string]bool {
	m := map[string]bool{"con": true, "prn": true, "aux": true, "nul": true}
	for d := '0'; d <= '9'; d++ {
		m["com"+string(d)] = true
		m["lpt"+string(d)] = true
	}
	return m
}()

// parseClaims reads the claims by exact name and refuses one that appears twice. A
// claim that is missing is the zero value, which the checks that follow refuse; a
// name that is not one of ours is ignored whatever its case.
func parseClaims(raw []byte) (claims, error) {
	fields, err := strictObject(raw)
	if err != nil {
		return claims{}, fmt.Errorf("%w: claims: %v", ErrClaims, err)
	}
	var c claims
	for name, target := range map[string]any{"iss": &c.Issuer, "sub": &c.Subject, "dev": &c.Device, "iat": &c.Issued, "exp": &c.Expires} {
		if value, ok := fields[name]; ok {
			if err := json.Unmarshal(value, target); err != nil {
				return claims{}, fmt.Errorf("%w: claim %s has the wrong type", ErrClaims, name)
			}
		}
	}
	return c, nil
}

// strictObject reads one JSON object and nothing after it. A member name that appears
// twice is an error (encoding/json would keep the last), and names are returned
// exactly as written, case and all.
func strictObject(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		name, ok := t.(string)
		if err != nil || !ok {
			return nil, errors.New("not a JSON object")
		}
		if _, dup := out[name]; dup {
			return nil, errors.New("a member appears twice")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, errors.New("not a JSON object")
		}
		out[name] = value
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, errors.New("not a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the object")
	}
	return out, nil
}

func validKeyID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}
