package convert

import (
	"crypto/sha3"
	"errors"
	"math/big"
)

// Minimal Ed448 / X448 public-key derivation (RFC 8032 §5.2.5, RFC 7748 §5).
// Only used to populate the JWK "x" member from a PEM private key; it is not
// a general-purpose or constant-time implementation.

var (
	// p = 2^448 - 2^224 - 1
	p448 = func() *big.Int {
		p := new(big.Int).Lsh(big.NewInt(1), 448)
		p.Sub(p, new(big.Int).Lsh(big.NewInt(1), 224))
		return p.Sub(p, big.NewInt(1))
	}()
	// Edwards curve x^2 + y^2 = 1 + d x^2 y^2 with d = -39081
	ed448D     = new(big.Int).Mod(big.NewInt(-39081), p448)
	ed448Bx, _ = new(big.Int).SetString("224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710", 10)
	ed448By, _ = new(big.Int).SetString("298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660", 10)
)

type edPoint struct{ x, y *big.Int }

func edAdd(a, b edPoint) edPoint {
	p := p448
	x1x2 := new(big.Int).Mul(a.x, b.x)
	y1y2 := new(big.Int).Mul(a.y, b.y)
	x1y2 := new(big.Int).Mul(a.x, b.y)
	y1x2 := new(big.Int).Mul(a.y, b.x)
	dxxyy := new(big.Int).Mul(x1x2, y1y2)
	dxxyy.Mul(dxxyy, ed448D).Mod(dxxyy, p)

	xn := new(big.Int).Add(x1y2, y1x2)
	xd := new(big.Int).Add(big.NewInt(1), dxxyy)
	yn := new(big.Int).Sub(y1y2, x1x2)
	yd := new(big.Int).Sub(big.NewInt(1), dxxyy)

	xd.ModInverse(xd.Mod(xd, p), p)
	yd.ModInverse(yd.Mod(yd, p), p)
	return edPoint{
		x: xn.Mul(xn, xd).Mod(xn, p),
		y: yn.Mul(yn, yd).Mod(yn, p),
	}
}

func edScalarMult(k *big.Int, pt edPoint) edPoint {
	r := edPoint{big.NewInt(0), big.NewInt(1)}
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = edAdd(r, r)
		if k.Bit(i) == 1 {
			r = edAdd(r, pt)
		}
	}
	return r
}

func leBytes(b []byte) *big.Int {
	rev := make([]byte, len(b))
	for i := range b {
		rev[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(rev)
}

func toLE(v *big.Int, n int) []byte {
	be := v.FillBytes(make([]byte, n))
	for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return be
}

// ed448Public derives the 57-byte public key from a 57-byte private key.
func ed448Public(priv []byte) ([]byte, error) {
	if len(priv) != 57 {
		return nil, errors.New("Ed448: private key must be 57 bytes")
	}
	h := make([]byte, 114)
	sh := sha3.NewSHAKE256()
	sh.Write(priv)
	sh.Read(h)
	s := h[:57]
	s[0] &= 0xFC
	s[56] = 0
	s[55] |= 0x80
	a := edScalarMult(leBytes(s), edPoint{ed448Bx, ed448By})
	out := toLE(a.y, 57)
	if a.x.Bit(0) == 1 {
		out[56] |= 0x80
	}
	return out, nil
}

// x448Public computes the 56-byte public key u = k * 5 on Curve448.
func x448Public(priv []byte) ([]byte, error) {
	if len(priv) != 56 {
		return nil, errors.New("X448: private key must be 56 bytes")
	}
	k := make([]byte, 56)
	copy(k, priv)
	k[0] &= 252
	k[55] |= 128
	return toLE(x448Ladder(leBytes(k), big.NewInt(5)), 56), nil
}

func x448Ladder(k, u *big.Int) *big.Int {
	p := p448
	a24 := big.NewInt(39081)
	x1 := u
	x2, z2 := big.NewInt(1), big.NewInt(0)
	x3, z3 := new(big.Int).Set(u), big.NewInt(1)
	swap := uint(0)
	mod := func(v *big.Int) *big.Int { return v.Mod(v, p) }
	for t := 447; t >= 0; t-- {
		kt := k.Bit(t)
		swap ^= kt
		if swap == 1 {
			x2, x3 = x3, x2
			z2, z3 = z3, z2
		}
		swap = kt
		A := mod(new(big.Int).Add(x2, z2))
		AA := mod(new(big.Int).Mul(A, A))
		B := mod(new(big.Int).Sub(x2, z2))
		BB := mod(new(big.Int).Mul(B, B))
		E := mod(new(big.Int).Sub(AA, BB))
		C := mod(new(big.Int).Add(x3, z3))
		D := mod(new(big.Int).Sub(x3, z3))
		DA := mod(new(big.Int).Mul(D, A))
		CB := mod(new(big.Int).Mul(C, B))
		t1 := mod(new(big.Int).Add(DA, CB))
		x3 = mod(t1.Mul(t1, t1))
		t2 := mod(new(big.Int).Sub(DA, CB))
		t2.Mul(t2, t2)
		z3 = mod(t2.Mul(mod(t2), x1))
		x2 = mod(new(big.Int).Mul(AA, BB))
		t3 := mod(new(big.Int).Mul(a24, E))
		t3.Add(AA, t3)
		z2 = mod(E.Mul(E, mod(t3)))
	}
	if swap == 1 {
		x2, z2 = x3, z3
	}
	z2.ModInverse(z2, p)
	return mod(x2.Mul(x2, z2))
}
