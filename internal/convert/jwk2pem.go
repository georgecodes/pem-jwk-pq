package convert

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/georgecodes/pem-jwk-pq/internal/jwk"
)

// JWKToPEM converts a JWK to a single PEM block. Private keys become PKCS#8
// "PRIVATE KEY" blocks (or PKCS#1 / SEC1 with Options.Traditional); public
// keys become SubjectPublicKeyInfo "PUBLIC KEY" blocks.
func JWKToPEM(k *jwk.Key, opts Options) (*pem.Block, error) {
	kty := k.String("kty")
	switch kty {
	case "RSA":
		return rsaToPEM(k, opts)
	case "EC":
		return ecToPEM(k, opts)
	case "OKP":
		return okpToPEM(k, opts)
	case "AKP":
		return akpToPEM(k, opts)
	case "":
		return nil, errors.New("JWK has no \"kty\" member")
	case "oct":
		return nil, errors.New("symmetric (\"oct\") keys have no PEM representation")
	default:
		return nil, fmt.Errorf("unsupported JWK key type %q", kty)
	}
}

func pkcs8Block(key any) (*pem.Block, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &pem.Block{Type: "PRIVATE KEY", Bytes: der}, nil
}

func spkiBlock(key any) (*pem.Block, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	return &pem.Block{Type: "PUBLIC KEY", Bytes: der}, nil
}

// ---- RSA ----

func rsaToPEM(k *jwk.Key, opts Options) (*pem.Block, error) {
	n, err := bigMember(k, "n")
	if err != nil {
		return nil, err
	}
	e, err := bigMember(k, "e")
	if err != nil {
		return nil, err
	}
	if !e.IsInt64() || e.Int64() > int64(^uint32(0)) || e.Sign() <= 0 {
		return nil, errors.New("RSA: public exponent out of range")
	}
	pub := &rsa.PublicKey{N: n, E: int(e.Int64())}

	if opts.PublicOnly || !k.Has("d") {
		if opts.Traditional {
			return &pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(pub)}, nil
		}
		return spkiBlock(pub)
	}

	d, err := bigMember(k, "d")
	if err != nil {
		return nil, err
	}
	priv := &rsa.PrivateKey{PublicKey: *pub, D: d}
	if k.Has("p") || k.Has("q") {
		p, err := bigMember(k, "p")
		if err != nil {
			return nil, err
		}
		q, err := bigMember(k, "q")
		if err != nil {
			return nil, err
		}
		priv.Primes = []*big.Int{p, q}
	} else {
		p, q, err := recoverRSAPrimes(n, e, d)
		if err != nil {
			return nil, err
		}
		priv.Primes = []*big.Int{p, q}
	}
	priv.Precompute()
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("RSA: invalid private key: %w", err)
	}
	if opts.Traditional {
		return &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}, nil
	}
	return pkcs8Block(priv)
}

// recoverRSAPrimes factors n given a consistent (e, d) pair, for JWKs that
// omit the CRT parameters.
func recoverRSAPrimes(n, e, d *big.Int) (*big.Int, *big.Int, error) {
	one := big.NewInt(1)
	k := new(big.Int).Mul(e, d)
	k.Sub(k, one)
	if k.Bit(0) == 1 {
		return nil, nil, errors.New("RSA: e*d-1 is odd; key is inconsistent")
	}
	t := 0
	for k.Bit(t) == 0 {
		t++
	}
	r := new(big.Int).Rsh(k, uint(t))
	nMinus1 := new(big.Int).Sub(n, one)
	for g := int64(2); g < 1000; g++ {
		y := new(big.Int).Exp(big.NewInt(g), r, n)
		if y.Cmp(one) == 0 || y.Cmp(nMinus1) == 0 {
			continue
		}
		for j := 0; j < t; j++ {
			x := new(big.Int).Mul(y, y)
			x.Mod(x, n)
			if x.Cmp(one) == 0 {
				p := new(big.Int).GCD(nil, nil, new(big.Int).Sub(y, one), n)
				if p.Cmp(one) == 0 || p.Cmp(n) == 0 {
					break
				}
				q := new(big.Int).Div(n, p)
				if p.Cmp(q) < 0 {
					p, q = q, p
				}
				return p, q, nil
			}
			if x.Cmp(nMinus1) == 0 {
				break
			}
			y = x
		}
	}
	return nil, nil, errors.New("RSA: unable to recover primes from (n, e, d); supply \"p\" and \"q\"")
}

func bigMember(k *jwk.Key, name string) (*big.Int, error) {
	b, err := k.MustBytes(name)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("jwk: member %q is empty", name)
	}
	return new(big.Int).SetBytes(b), nil
}

// ---- EC ----

func ecToPEM(k *jwk.Key, opts Options) (*pem.Block, error) {
	crv := k.String("crv")
	var curve elliptic.Curve
	var ecdhCurve ecdh.Curve
	switch crv {
	case "P-256":
		curve, ecdhCurve = elliptic.P256(), ecdh.P256()
	case "P-384":
		curve, ecdhCurve = elliptic.P384(), ecdh.P384()
	case "P-521":
		curve, ecdhCurve = elliptic.P521(), ecdh.P521()
	case "":
		return nil, errors.New("EC: missing \"crv\"")
	default:
		return nil, fmt.Errorf("EC: unsupported curve %q (supported: P-256, P-384, P-521)", crv)
	}
	size := (curve.Params().BitSize + 7) / 8
	x, err := k.MustBytes("x")
	if err != nil {
		return nil, err
	}
	y, err := k.MustBytes("y")
	if err != nil {
		return nil, err
	}
	if len(x) != size || len(y) != size {
		return nil, fmt.Errorf("EC: %s coordinates must be %d bytes (got x=%d, y=%d)", crv, size, len(x), len(y))
	}
	point := append(append([]byte{0x04}, x...), y...)
	if _, err := ecdhCurve.NewPublicKey(point); err != nil {
		return nil, fmt.Errorf("EC: invalid public point: %w", err)
	}
	pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}

	if opts.PublicOnly || !k.Has("d") {
		return spkiBlock(pub)
	}
	d, err := k.MustBytes("d")
	if err != nil {
		return nil, err
	}
	if len(d) != size {
		return nil, fmt.Errorf("EC: %s private scalar must be %d bytes (got %d)", crv, size, len(d))
	}
	dk, err := ecdhCurve.NewPrivateKey(d)
	if err != nil {
		return nil, fmt.Errorf("EC: invalid private scalar: %w", err)
	}
	if !bytes.Equal(dk.PublicKey().Bytes(), point) {
		return nil, errors.New("EC: public point does not match the private scalar")
	}
	priv := &ecdsa.PrivateKey{PublicKey: *pub, D: new(big.Int).SetBytes(d)}
	if opts.Traditional {
		der, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			return nil, err
		}
		return &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}, nil
	}
	return pkcs8Block(priv)
}

// ---- OKP ----

func okpToPEM(k *jwk.Key, opts Options) (*pem.Block, error) {
	crv := k.String("crv")
	x, err := k.Bytes("x")
	if err != nil {
		return nil, err
	}
	var d []byte
	if !opts.PublicOnly {
		if d, err = k.Bytes("d"); err != nil {
			return nil, err
		}
	}
	if x == nil && d == nil {
		return nil, errors.New("OKP: missing \"x\"")
	}

	switch crv {
	case "Ed25519":
		if d != nil {
			if len(d) != ed25519.SeedSize {
				return nil, fmt.Errorf("Ed25519: \"d\" must be %d bytes", ed25519.SeedSize)
			}
			priv := ed25519.NewKeyFromSeed(d)
			if x != nil && !bytes.Equal(x, priv.Public().(ed25519.PublicKey)) {
				return nil, errors.New("Ed25519: \"x\" does not match \"d\"")
			}
			return pkcs8Block(priv)
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("Ed25519: \"x\" must be %d bytes", ed25519.PublicKeySize)
		}
		return spkiBlock(ed25519.PublicKey(x))

	case "X25519":
		if d != nil {
			priv, err := ecdh.X25519().NewPrivateKey(d)
			if err != nil {
				return nil, fmt.Errorf("X25519: %w", err)
			}
			if x != nil && !bytes.Equal(x, priv.PublicKey().Bytes()) {
				return nil, errors.New("X25519: \"x\" does not match \"d\"")
			}
			return pkcs8Block(priv)
		}
		pub, err := ecdh.X25519().NewPublicKey(x)
		if err != nil {
			return nil, fmt.Errorf("X25519: %w", err)
		}
		return spkiBlock(pub)

	case "Ed448", "X448":
		oid, derive, pubLen := oidEd448, ed448Public, 57
		if crv == "X448" {
			oid, derive, pubLen = oidX448, x448Public, 56
		}
		if d != nil {
			pub, err := derive(d)
			if err != nil {
				return nil, err
			}
			if x != nil && !bytes.Equal(x, pub) {
				return nil, fmt.Errorf("%s: \"x\" does not match \"d\"", crv)
			}
			inner, err := asn1.Marshal(d)
			if err != nil {
				return nil, err
			}
			der, err := marshalPKCS8(oid, inner)
			if err != nil {
				return nil, err
			}
			return &pem.Block{Type: "PRIVATE KEY", Bytes: der}, nil
		}
		if len(x) != pubLen {
			return nil, fmt.Errorf("%s: \"x\" must be %d bytes", crv, pubLen)
		}
		der, err := marshalSPKI(oid, x)
		if err != nil {
			return nil, err
		}
		return &pem.Block{Type: "PUBLIC KEY", Bytes: der}, nil

	case "":
		return nil, errors.New("OKP: missing \"crv\"")
	default:
		return nil, fmt.Errorf("OKP: unsupported curve %q", crv)
	}
}

// ---- AKP (RFC 9964 and drafts building on it) ----

func akpToPEM(k *jwk.Key, opts Options) (*pem.Block, error) {
	alg := k.String("alg")
	if alg == "" {
		return nil, errors.New("AKP: \"alg\" is required (RFC 9964)")
	}
	pub, err := k.Bytes("pub")
	if err != nil {
		return nil, err
	}
	var priv []byte
	if !opts.PublicOnly {
		if priv, err = k.Bytes("priv"); err != nil {
			return nil, err
		}
	}
	if pub == nil && priv == nil {
		return nil, errors.New("AKP: missing \"pub\"")
	}

	switch {
	case strings.HasPrefix(alg, "ML-DSA-"):
		return mldsaToPEM(alg, pub, priv)
	case strings.HasPrefix(alg, "ML-KEM-"):
		return mlkemToPEM(alg, pub, priv)
	case strings.HasPrefix(alg, "SLH-DSA-"):
		return slhdsaToPEM(alg, pub, priv)
	}
	return nil, fmt.Errorf("AKP: unsupported algorithm %q", alg)
}

func mldsaToPEM(alg string, pub, priv []byte) (*pem.Block, error) {
	if alg != "ML-DSA-44" && alg != "ML-DSA-65" && alg != "ML-DSA-87" {
		return nil, fmt.Errorf("unsupported algorithm %q", alg)
	}
	params := mldsaParams(alg)
	if priv != nil {
		if len(priv) != mldsa.PrivateKeySize {
			return nil, fmt.Errorf("%s: \"priv\" must be the %d-byte seed (got %d bytes; expanded keys are not permitted by RFC 9964)", alg, mldsa.PrivateKeySize, len(priv))
		}
		sk, err := mldsa.NewPrivateKey(params, priv)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", alg, err)
		}
		if pub != nil && !bytes.Equal(pub, sk.PublicKey().Bytes()) {
			return nil, fmt.Errorf("%s: \"pub\" does not match the key derived from \"priv\"", alg)
		}
		return pkcs8Block(sk)
	}
	pk, err := mldsa.NewPublicKey(params, pub)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", alg, err)
	}
	return spkiBlock(pk)
}

func mlkemToPEM(alg string, pub, priv []byte) (*pem.Block, error) {
	ps := mlkemByName(alg)
	if ps == nil {
		return nil, fmt.Errorf("unsupported algorithm %q", alg)
	}
	if priv != nil {
		if len(priv) != ps.seedLen {
			return nil, fmt.Errorf("%s: \"priv\" must be the %d-byte seed d||z (got %d bytes)", alg, ps.seedLen, len(priv))
		}
		derived, err := mlkemPublicFromSeed(ps, priv)
		if err != nil {
			return nil, err
		}
		if pub != nil && !bytes.Equal(derived, pub) {
			return nil, fmt.Errorf("%s: \"pub\" does not match the key derived from \"priv\"", alg)
		}
		inner, err := marshalSeedChoice(priv)
		if err != nil {
			return nil, err
		}
		der, err := marshalPKCS8(ps.oid, inner)
		if err != nil {
			return nil, err
		}
		return &pem.Block{Type: "PRIVATE KEY", Bytes: der}, nil
	}
	if len(pub) != ps.ekSize {
		return nil, fmt.Errorf("%s: \"pub\" must be %d bytes (got %d)", alg, ps.ekSize, len(pub))
	}
	der, err := marshalSPKI(ps.oid, pub)
	if err != nil {
		return nil, err
	}
	return &pem.Block{Type: "PUBLIC KEY", Bytes: der}, nil
}

func slhdsaToPEM(alg string, pub, priv []byte) (*pem.Block, error) {
	ps := slhdsaByName(alg)
	if ps == nil {
		return nil, fmt.Errorf("unsupported algorithm %q", alg)
	}
	if priv != nil {
		if len(priv) != 4*ps.n {
			return nil, fmt.Errorf("%s: \"priv\" must be %d bytes (got %d)", alg, 4*ps.n, len(priv))
		}
		if pub != nil && !bytes.Equal(pub, priv[2*ps.n:]) {
			return nil, fmt.Errorf("%s: \"pub\" does not match PK.seed||PK.root in \"priv\"", alg)
		}
		der, err := marshalPKCS8(ps.oid, priv)
		if err != nil {
			return nil, err
		}
		return &pem.Block{Type: "PRIVATE KEY", Bytes: der}, nil
	}
	if len(pub) != 2*ps.n {
		return nil, fmt.Errorf("%s: \"pub\" must be %d bytes (got %d)", alg, 2*ps.n, len(pub))
	}
	der, err := marshalSPKI(ps.oid, pub)
	if err != nil {
		return nil, err
	}
	return &pem.Block{Type: "PUBLIC KEY", Bytes: der}, nil
}
