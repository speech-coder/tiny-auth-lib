// Package tinyauth verifies, and makes, the signed identity token that
// tiny-auth-ws gives a request after it has checked the session, and that every
// service behind the proxy checks before it believes who is calling.
//
// A service must not trust a bare user-id header: anything that can reach it
// could write one. It trusts a token only if the signature on it was made by a
// key it holds the public half of. This package is that check, written once so
// that the orchestrator and the search service cannot each get it slightly wrong.
//
// The token is a compact JWS (RFC 7515), the familiar three base64url parts, with
// the algorithm fixed to EdDSA (Ed25519, RFC 8037) and nothing else accepted:
//
//	header   {"alg":"EdDSA","kid":"<key id>","typ":"JWT"}
//	claims   {"iss":"<issuer>","sub":"<user id>","dev":"<device id>","iat":<s>,"exp":<s>}
//
// The lifetime is about a minute, because the proxy asks for a fresh one on every
// request (design 02, Q55) and a token that leaks is then useless almost at once.
//
// What a verifier does, in this order, and refuses on any failure:
//
//  1. there is a token, of a sane length, of three base64url parts;
//  2. the header is exactly alg, kid and typ, the algorithm is EdDSA, and the key
//     id is one it knows (it tries that key only, never "any key that fits");
//  3. the signature is valid, BEFORE any claim is looked at: nothing in a token that
//     has not been authenticated is used for anything;
//  4. the issuer is the one it expects, the user and device are ordinary ids (one
//     safe path segment: lowercase letters, digits and . _ - inside, at most 128
//     bytes: a user id becomes a folder name downstream), and the times make sense:
//     not expired, not from the future, and not valid for longer than a token ever
//     should be, whatever its issuer says.
//
// The header and the claims are read by exact name and each name once, and the keys
// a verifier trusts are checked when loaded (on the curve, not of small order,
// which the standard library's Ed25519 does not refuse and for which any signature
// verifies).
//
// Time is injected, so "a minute and a second later" is tested without waiting.
package tinyauth
