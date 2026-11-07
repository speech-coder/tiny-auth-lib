# tiny-auth-lib

The Go library that **verifies the signed identity token** every service behind the
proxy checks before it believes who is calling, and that **makes** one (for
`tiny-auth-ws` and for tests). One implementation, so the orchestrator
(`xkl-workshop`) and the search service (`tiny-finder-ws`) cannot each get it
slightly wrong. Standard library only.

> Private while incubating; to be released as MIT alongside the other repositories
> (W20). No LICENSE file yet.

## Why a signed token

A service behind the proxy must not trust a bare `X-User-Id` header: anything that
can reach it could write one. `tiny-auth-ws` validates the session, the proxy hands
each request a short-lived token **signed with an Ed25519 key**, and the service
believes it only if the signature verifies against a public key it holds. The proxy
also strips any copy the client sent, but nothing depends on that: a forged header
is worth nothing.

## The token

A compact JWS ([RFC 7515]) with the algorithm fixed to **EdDSA** ([RFC 8037]),
and nothing else accepted:

```
header   {"alg":"EdDSA","kid":"<key id>","typ":"JWT"}
claims   {"iss":"<issuer>","sub":"<user id>","dev":"<device id>","iat":<s>,"exp":<s>}
```

About 250 bytes, valid for about a minute (the proxy asks for a fresh one per
request, so a leaked one is useless almost at once). Because it is a standard JWS
any JWT tool can read it, which helps when debugging; the verifier is nonetheless
far stricter than a general JWT library.

## What a verifier refuses

In this order, on any failure (`Verify` returns one of the `Err…` values, never an
identity):

1. no token, or one over 4 KiB, or not three non-empty base64url parts (strictly:
   no padding, no whitespace, nothing outside the alphabet, no stray bits);
2. a header that is not exactly `alg`, `kid`, `typ` (so no `jwk`, `jku`, `x5c`,
   `crit`...), whose `alg` is not `EdDSA` (`none`, `HS256` with the public key as the
   secret, and the rest are refused), or whose `kid` is not a key it holds. It tries
   **that key only**, never "whichever fits";
3. a bad signature — checked **before any claim is read**: nothing in an
   unauthenticated token is used for anything, not even to say what is wrong with it;
4. another issuer; a user or device id that is missing, over 256 bytes, or holds a
   control character; no issue or expiry time;
5. a token valid for longer than `MaxLifetime` (default 5 minutes) whatever its
   issuer says, so a misconfigured issuer or a stolen key cannot make a token that
   lasts days; one expired or from the future, with a leeway for clock difference
   (default 5 s, either side).

Unknown extra claims are ignored, not refused, so a newer issuer can add to a token
without breaking the services behind it.

## Using it

```go
keys, _ := tinyauth.ParseKeySet(jwksFileBytes)           // {"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"..."}]}
v, _ := tinyauth.NewVerifier(tinyauth.VerifierOptions{Keys: keys, Issuer: "tiny-auth-ws"})

protected := tinyauth.Middleware(v, tinyauth.MiddlewareOptions{
	Public:   func(r *http.Request) bool { return r.URL.Path == "/api/health" },
	OnReject: func(r *http.Request, err error) { log.Warn("refused", "err", err) },
})(handler)

// in a handler:
id, ok := tinyauth.FromContext(r.Context())   // id.UserID, id.DeviceID
```

The middleware **fails closed**: with no `Public` function everything is protected,
so a route added next year is protected without anyone remembering to say so. A
refused request gets `401 {"error":"unauthenticated"}` and nothing about why; the
reason goes to `OnReject` for the log. The token is read from `X-Tiny-Auth-Token`
(`DefaultHeader`); more than one copy of the header is refused.

To be a signed-in user in a test:

```go
s, _ := tinyauth.NewSigner(tinyauth.SignerOptions{KeyID: "k1", Issuer: "tiny-auth-ws", Key: privateKey})
token, _ := s.Sign("alice", "laptop")
```

## Keys and rotation

Verifiers hold a **set** of public keys by id; `tiny-auth-ws` signs with one. To
rotate with no downtime and no restart:

1. add the new public key to the set (`ReplaceKeys`, or reload the file);
2. switch `tiny-auth-ws` to sign with it;
3. after a minute (the token lifetime) remove the old one.

`ReplaceKeys` swaps the whole set atomically and leaves the old set in place if the
new one is not usable. The key file is a JWK Set; `MarshalKeySet` writes one.

## What it does not do

Sessions, login, e-mail, the allow-list and revocation are `tiny-auth-ws`'s. A token
is not revocable: it simply expires within its minute, which is the point. Nothing
here fetches keys over the network.

## Tests

`go test ./...` (the verifier is also fuzzed: `go test -fuzz FuzzVerify…`). Among
them: every one-bit change to a token and every truncation of it is refused; the
RFC 8037 example signature is reproduced, so the Ed25519 is the same as every other
tool's; tampered, expired, wrong-key, unknown-key, wrong-issuer, algorithm-confusion
and malformed tokens are each refused. Every security test was also run against a
**deliberately broken build**: 21 defects were injected one at a time (signature not
checked, any algorithm accepted, unknown key id falling back to another key, expiry
ignored, issuer ignored, lifetime not bounded, loose base64, first of several
headers used, middleware failing open, everything public by default, keys shared
with the caller, an empty user id accepted, and more) and each one fails a test.

[RFC 7515]: https://www.rfc-editor.org/rfc/rfc7515
[RFC 8037]: https://www.rfc-editor.org/rfc/rfc8037
