package convert

import (
	"crypto/sha3"
	"fmt"
)

// ML-KEM encapsulation-key derivation from a 64-byte seed (FIPS 203
// K-PKE.KeyGen). The Go standard library covers ML-KEM-768 and ML-KEM-1024;
// this is used for ML-KEM-512 and cross-checked against the standard library
// for the other two in tests. Only the public key is produced.

const mlkemQ = 3329

// zetas[i] = 17^BitRev7(i) mod q, used by the NTT (FIPS 203 Appendix).
var mlkemZetas = func() [128]uint16 {
	var z [128]uint16
	bitrev7 := func(i int) int {
		r := 0
		for b := 0; b < 7; b++ {
			r |= ((i >> b) & 1) << (6 - b)
		}
		return r
	}
	for i := range z {
		v := 1
		for j := 0; j < bitrev7(i); j++ {
			v = v * 17 % mlkemQ
		}
		z[i] = uint16(v)
	}
	return z
}()

type mlkemPoly [256]uint16

func mlkemNTT(f *mlkemPoly) {
	i := 1
	for length := 128; length >= 2; length /= 2 {
		for start := 0; start < 256; start += 2 * length {
			zeta := uint32(mlkemZetas[i])
			i++
			for j := start; j < start+length; j++ {
				t := zeta * uint32(f[j+length]) % mlkemQ
				f[j+length] = uint16((uint32(f[j]) + mlkemQ - t) % mlkemQ)
				f[j] = uint16((uint32(f[j]) + t) % mlkemQ)
			}
		}
	}
}

// mlkemMulNTT returns f∘g in the NTT domain (FIPS 203 Algorithm 11).
func mlkemMulNTT(f, g *mlkemPoly) mlkemPoly {
	var h mlkemPoly
	for i := 0; i < 128; i++ {
		a0, a1 := uint32(f[2*i]), uint32(f[2*i+1])
		b0, b1 := uint32(g[2*i]), uint32(g[2*i+1])
		gm := uint32(mlkemGammas[i])
		h[2*i] = uint16((a0*b0%mlkemQ + a1*b1%mlkemQ*gm) % mlkemQ)
		h[2*i+1] = uint16((a0*b1 + a1*b0) % mlkemQ)
	}
	return h
}

// mlkemGammas[i] = 17^(2*BitRev7(i)+1) mod q.
var mlkemGammas = func() [128]uint16 {
	var g [128]uint16
	bitrev7 := func(i int) int {
		r := 0
		for b := 0; b < 7; b++ {
			r |= ((i >> b) & 1) << (6 - b)
		}
		return r
	}
	for i := range g {
		v := 1
		for j := 0; j < 2*bitrev7(i)+1; j++ {
			v = v * 17 % mlkemQ
		}
		g[i] = uint16(v)
	}
	return g
}()

// mlkemSampleNTT implements FIPS 203 Algorithm 7.
func mlkemSampleNTT(rho []byte, j, i byte) mlkemPoly {
	xof := sha3.NewSHAKE128()
	xof.Write(rho)
	xof.Write([]byte{j, i})
	var a mlkemPoly
	var buf [3]byte
	n := 0
	for n < 256 {
		xof.Read(buf[:])
		d1 := uint16(buf[0]) | uint16(buf[1]&0x0f)<<8
		d2 := uint16(buf[1]>>4) | uint16(buf[2])<<4
		if d1 < mlkemQ {
			a[n] = d1
			n++
		}
		if d2 < mlkemQ && n < 256 {
			a[n] = d2
			n++
		}
	}
	return a
}

// mlkemSamplePolyCBD implements FIPS 203 Algorithm 8 for eta in {2, 3}.
func mlkemSamplePolyCBD(b []byte, eta int) mlkemPoly {
	bit := func(idx int) uint16 { return uint16(b[idx/8]>>(idx%8)) & 1 }
	var f mlkemPoly
	for i := 0; i < 256; i++ {
		var x, y uint16
		for j := 0; j < eta; j++ {
			x += bit(2*i*eta + j)
			y += bit(2*i*eta + eta + j)
		}
		f[i] = (x + mlkemQ - y) % mlkemQ
	}
	return f
}

func mlkemPRF(eta int, s []byte, b byte) []byte {
	h := sha3.NewSHAKE256()
	h.Write(s)
	h.Write([]byte{b})
	out := make([]byte, 64*eta)
	h.Read(out)
	return out
}

// mlkemByteEncode12 packs 256 12-bit coefficients into 384 bytes.
func mlkemByteEncode12(f *mlkemPoly) []byte {
	out := make([]byte, 384)
	for i := 0; i < 128; i++ {
		a, b := f[2*i], f[2*i+1]
		out[3*i] = byte(a)
		out[3*i+1] = byte(a>>8) | byte(b&0x0f)<<4
		out[3*i+2] = byte(b >> 4)
	}
	return out
}

// mlkemEncapsulationKeyFromSeed derives ek = ByteEncode12(t̂) || ρ from the
// 64-byte seed d || z for module rank k (2, 3 or 4).
func mlkemEncapsulationKeyFromSeed(k int, seed []byte) ([]byte, error) {
	if len(seed) != 64 {
		return nil, fmt.Errorf("ML-KEM: seed must be 64 bytes, got %d", len(seed))
	}
	eta1 := 2
	if k == 2 {
		eta1 = 3
	}
	d := seed[:32]
	g := sha3.New512()
	g.Write(d)
	g.Write([]byte{byte(k)})
	rhoSigma := g.Sum(nil)
	rho, sigma := rhoSigma[:32], rhoSigma[32:]

	A := make([][]mlkemPoly, k)
	for i := 0; i < k; i++ {
		A[i] = make([]mlkemPoly, k)
		for j := 0; j < k; j++ {
			A[i][j] = mlkemSampleNTT(rho, byte(j), byte(i))
		}
	}
	var n byte
	s := make([]mlkemPoly, k)
	e := make([]mlkemPoly, k)
	for i := 0; i < k; i++ {
		s[i] = mlkemSamplePolyCBD(mlkemPRF(eta1, sigma, n), eta1)
		n++
	}
	for i := 0; i < k; i++ {
		e[i] = mlkemSamplePolyCBD(mlkemPRF(eta1, sigma, n), eta1)
		n++
	}
	for i := 0; i < k; i++ {
		mlkemNTT(&s[i])
		mlkemNTT(&e[i])
	}
	ek := make([]byte, 0, 384*k+32)
	for i := 0; i < k; i++ {
		t := e[i]
		for j := 0; j < k; j++ {
			prod := mlkemMulNTT(&A[i][j], &s[j])
			for c := range t {
				t[c] = (t[c] + prod[c]) % mlkemQ
			}
		}
		ek = append(ek, mlkemByteEncode12(&t)...)
	}
	return append(ek, rho...), nil
}
