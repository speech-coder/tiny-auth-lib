package tinyauth

import (
	"crypto/ed25519"
	"errors"
	"math/big"
)

// Ed25519 verification in the standard library does not refuse a public key that is
// a point of small order: the identity, or one of the seven others whose multiples
// by 8 are the identity. For such a key a signature of almost all zeros is valid for
// ANY message, so a verifier that trusted one would accept a forged token for any
// user. A key set is read from a file an operator writes, and a mistake there (an
// all-zero key from an unfilled template) should not be a way in, so keys are
// checked when they are loaded: on the curve, canonically encoded, and not of small
// order. The arithmetic is done here with math/big, once per key at load time; it is
// not on the path of a request.

var (
	fieldP     = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	groupOrder = func() *big.Int {
		l, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
		return l.Add(l, new(big.Int).Lsh(big.NewInt(1), 252))
	}()
	// d = -121665/121666 mod p, the constant of the curve -x^2 + y^2 = 1 + d x^2 y^2.
	curveD = func() *big.Int {
		d := new(big.Int).Mul(big.NewInt(-121665), new(big.Int).ModInverse(big.NewInt(121666), fieldP))
		return d.Mod(d, fieldP)
	}()
	// sqrt(-1) mod p.
	sqrtM1 = new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(fieldP, big.NewInt(1)), 2), fieldP)
)

type point struct{ x, y *big.Int }

func identityPoint() point { return point{big.NewInt(0), big.NewInt(1)} }

func (p point) isIdentity() bool { return p.x.Sign() == 0 && p.y.Cmp(big.NewInt(1)) == 0 }

func mod(a *big.Int) *big.Int { return a.Mod(a, fieldP) }

// decodePoint reads a 32-byte point encoding (RFC 8032, 5.1.3). It refuses an
// encoding that is not the canonical one (y not below p) and one that is not on the
// curve.
func decodePoint(b []byte) (point, error) {
	if len(b) != 32 {
		return point{}, errors.New("a public key is 32 bytes")
	}
	le := make([]byte, 32) // big endian, top bit cleared
	for i := 0; i < 32; i++ {
		le[31-i] = b[i]
	}
	sign := uint(le[0] >> 7)
	le[0] &= 0x7f
	y := new(big.Int).SetBytes(le)
	if y.Cmp(fieldP) >= 0 {
		return point{}, errors.New("not the canonical encoding of a point")
	}
	y2 := mod(new(big.Int).Mul(y, y))
	u := mod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := mod(new(big.Int).Add(new(big.Int).Mul(curveD, y2), big.NewInt(1)))
	if v.Sign() == 0 {
		return point{}, errors.New("not on the curve")
	}
	x2 := mod(new(big.Int).Mul(u, new(big.Int).ModInverse(v, fieldP)))
	// p = 5 mod 8, so a root of x2, if there is one, is x2^((p+3)/8) or that times sqrt(-1).
	x := new(big.Int).Exp(x2, new(big.Int).Rsh(new(big.Int).Add(fieldP, big.NewInt(3)), 3), fieldP)
	if mod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		x = mod(x.Mul(x, sqrtM1))
		if mod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
			return point{}, errors.New("not on the curve")
		}
	}
	if x.Sign() == 0 && sign == 1 {
		return point{}, errors.New("not a valid encoding of a point")
	}
	if x.Bit(0) != sign {
		x = new(big.Int).Sub(fieldP, x)
	}
	return point{x, y}, nil
}

// encode is decodePoint's inverse.
func (p point) encode() ed25519.PublicKey {
	out := make([]byte, 32)
	yb := p.y.Bytes()
	for i, v := range yb {
		out[len(yb)-1-i] = v
	}
	out[31] |= byte(p.x.Bit(0)) << 7
	return out
}

// addPoints is the complete addition law of the curve (a = -1 is a square and d is
// not), so there is no case for the identity or for doubling and the denominators are
// never zero.
func addPoints(a, b point) point {
	x1x2 := mod(new(big.Int).Mul(a.x, b.x))
	y1y2 := mod(new(big.Int).Mul(a.y, b.y))
	dxy := mod(new(big.Int).Mul(curveD, mod(new(big.Int).Mul(x1x2, y1y2))))
	xNum := mod(new(big.Int).Add(new(big.Int).Mul(a.x, b.y), new(big.Int).Mul(a.y, b.x)))
	xDen := mod(new(big.Int).Add(big.NewInt(1), dxy))
	yNum := mod(new(big.Int).Add(y1y2, x1x2))
	yDen := mod(new(big.Int).Sub(big.NewInt(1), dxy))
	return point{
		mod(new(big.Int).Mul(xNum, new(big.Int).ModInverse(xDen, fieldP))),
		mod(new(big.Int).Mul(yNum, new(big.Int).ModInverse(yDen, fieldP))),
	}
}

func mulPoint(p point, k *big.Int) point {
	r := identityPoint()
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = addPoints(r, r)
		if k.Bit(i) == 1 {
			r = addPoints(r, p)
		}
	}
	return r
}

// checkPublicKey says whether key is safe to verify with: a canonically encoded
// point on the curve that is not of small order.
func checkPublicKey(key ed25519.PublicKey) error {
	p, err := decodePoint(key)
	if err != nil {
		return err
	}
	if mulPoint(p, big.NewInt(8)).isIdentity() {
		return errors.New("a point of small order, with which any signature verifies")
	}
	return nil
}
