package convert

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"

	"github.com/georgecodes/pem-jwk-pq/internal/jwk"
)

// Options controls conversion in both directions.
type Options struct {
	// PublicOnly strips private material from the output.
	PublicOnly bool
	// Kid sets the "kid" member to this value when converting to JWK.
	Kid string
	// AddKid adds an RFC 7638 thumbprint as "kid" when converting to JWK, if
	// no kid has been set otherwise.
	AddKid bool
	// Extras are additional members appended to every JWK produced.
	Extras []jwk.Member
	// Traditional emits PKCS#1 ("RSA PRIVATE KEY" / "RSA PUBLIC KEY") and
	// SEC1 ("EC PRIVATE KEY") PEM instead of PKCS#8 / SPKI where applicable.
	Traditional bool
	// Compact emits single-line JSON.
	Compact bool
}

// PEMToJWK converts one PEM block to a JWK.
func PEMToJWK(block *pem.Block, opts Options) (*jwk.Key, error) {
	key, err := parsePEMBlock(block)
	if err != nil {
		return nil, err
	}
	k, err := keyToJWK(key, opts.PublicOnly)
	if err != nil {
		return nil, err
	}
	for _, m := range opts.Extras {
		k.Set(m.Key, m.Value)
	}
	if opts.Kid != "" {
		k.Set("kid", opts.Kid)
	}
	if opts.AddKid && !k.Has("kid") {
		tp, err := k.Thumbprint()
		if err != nil {
			return nil, err
		}
		k.Set("kid", tp)
	}
	return k, nil
}

func parsePEMBlock(block *pem.Block) (any, error) {
	switch block.Type {
	case "PRIVATE KEY":
		return parsePKCS8(block.Bytes)
	case "PUBLIC KEY":
		return parseSPKI(block.Bytes)
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(block.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "CERTIFICATE":
		return parseCertificatePublicKey(block.Bytes)
	case "ENCRYPTED PRIVATE KEY":
		return nil, errors.New("encrypted PKCS#8 keys are not supported; decrypt first (e.g. `openssl pkey -in key.pem`)")
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}
}

// parsePKCS8 uses the standard library where it can and falls back to a
// local decoder for ML-KEM, SLH-DSA, Ed448, X448 and non-seed ML-DSA forms.
func parsePKCS8(der []byte) (any, error) {
	key, stdErr := x509.ParsePKCS8PrivateKey(der)
	if stdErr == nil {
		return key, nil
	}
	var p pkcs8
	if rest, err := asn1.Unmarshal(der, &p); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("parse PKCS#8: %w", stdErr)
	}
	oid := p.Algo.Algorithm

	if name := mldsaNameByOID(oid); name != "" {
		ch, err := parsePQPrivateKeyChoice(p.PrivateKey, mldsa.PrivateKeySize, name)
		if err != nil {
			return nil, err
		}
		if ch.seed == nil {
			return nil, fmt.Errorf("%s: private key is in expanded-only form (%d bytes) with no seed; "+
				"a JWK needs the 32-byte seed (RFC 9964) and the public key cannot be derived without it. "+
				"Re-export the key in seed form", name, len(ch.expanded))
		}
		return mldsa.NewPrivateKey(mldsaParams(name), ch.seed)
	}

	if ps := mlkemByOID(oid); ps != nil {
		ch, err := parsePQPrivateKeyChoice(p.PrivateKey, ps.seedLen, ps.name)
		if err != nil {
			return nil, err
		}
		k := &mlkemKey{params: ps, seed: ch.seed, expanded: ch.expanded}
		if k.expanded != nil {
			if len(k.expanded) != ps.dkSize {
				return nil, fmt.Errorf("%s: expanded key is %d bytes, want %d", ps.name, len(k.expanded), ps.dkSize)
			}
			// dk = dk_PKE || ek || H(ek) || z ; dk_PKE is 384k bytes.
			off := 384 * ps.k
			k.pub = k.expanded[off : off+ps.ekSize]
		}
		if k.seed != nil {
			pub, err := mlkemPublicFromSeed(ps, k.seed)
			if err != nil {
				return nil, err
			}
			if k.pub != nil && !bytes.Equal(pub, k.pub) {
				return nil, fmt.Errorf("%s: seed and expanded key disagree on the public key", ps.name)
			}
			k.pub = pub
		}
		return k, nil
	}

	if ps := slhdsaByOID(oid); ps != nil {
		raw := p.PrivateKey
		// Tolerate a double-wrapped OCTET STRING produced by some early tools.
		if len(raw) == 4*ps.n+2 && raw[0] == asn1.TagOctetString && int(raw[1]) == 4*ps.n {
			raw = raw[2:]
		}
		if len(raw) != 4*ps.n {
			return nil, fmt.Errorf("%s: private key is %d bytes, want %d", ps.name, len(raw), 4*ps.n)
		}
		return &slhdsaKey{params: ps, priv: raw, pub: raw[2*ps.n:]}, nil
	}

	if oid.Equal(oidEd448) || oid.Equal(oidX448) {
		var raw []byte
		if rest, err := asn1.Unmarshal(p.PrivateKey, &raw); err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("Ed448/X448: private key is not an OCTET STRING")
		}
		k := &okp448Key{priv: raw}
		var err error
		if oid.Equal(oidEd448) {
			k.crv = "Ed448"
			k.pub, err = ed448Public(raw)
		} else {
			k.crv = "X448"
			k.pub, err = x448Public(raw)
		}
		if err != nil {
			return nil, err
		}
		if p.PublicKey.BitLength > 0 && !bytes.Equal(p.PublicKey.Bytes, k.pub) {
			return nil, fmt.Errorf("%s: embedded public key does not match the private key", k.crv)
		}
		return k, nil
	}

	return nil, fmt.Errorf("parse PKCS#8 (algorithm %s): %w", oid, stdErr)
}

func parseSPKI(der []byte) (any, error) {
	key, stdErr := x509.ParsePKIXPublicKey(der)
	if stdErr == nil {
		return key, nil
	}
	var s spki
	if rest, err := asn1.Unmarshal(der, &s); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("parse SubjectPublicKeyInfo: %w", stdErr)
	}
	oid := s.Algo.Algorithm
	raw := s.PublicKey.Bytes
	if s.PublicKey.BitLength%8 != 0 {
		return nil, errors.New("parse SubjectPublicKeyInfo: public key bit string is not byte aligned")
	}
	check := func(name string, want int) error {
		if len(raw) != want {
			return fmt.Errorf("%s: public key is %d bytes, want %d", name, len(raw), want)
		}
		return nil
	}
	switch {
	case mlkemByOID(oid) != nil:
		ps := mlkemByOID(oid)
		if err := check(ps.name, ps.ekSize); err != nil {
			return nil, err
		}
		return &mlkemKey{params: ps, pub: raw}, nil
	case slhdsaByOID(oid) != nil:
		ps := slhdsaByOID(oid)
		if err := check(ps.name, 2*ps.n); err != nil {
			return nil, err
		}
		return &slhdsaKey{params: ps, pub: raw}, nil
	case oid.Equal(oidEd448):
		if err := check("Ed448", 57); err != nil {
			return nil, err
		}
		return &okp448Key{crv: "Ed448", pub: raw}, nil
	case oid.Equal(oidX448):
		if err := check("X448", 56); err != nil {
			return nil, err
		}
		return &okp448Key{crv: "X448", pub: raw}, nil
	}
	return nil, fmt.Errorf("parse SubjectPublicKeyInfo (algorithm %s): %w", oid, stdErr)
}

// parseCertificatePublicKey extracts the SubjectPublicKeyInfo from an X.509
// certificate, without relying on the standard library understanding the
// algorithm.
func parseCertificatePublicKey(der []byte) (any, error) {
	if cert, err := x509.ParseCertificate(der); err == nil {
		if cert.PublicKey != nil {
			return cert.PublicKey, nil
		}
		return parseSPKI(cert.RawSubjectPublicKeyInfo)
	}
	// Manual walk: Certificate ::= SEQUENCE { tbsCertificate SEQUENCE {
	//   version [0] OPTIONAL, serialNumber, signature, issuer, validity,
	//   subject, subjectPublicKeyInfo, ... } ... }
	var cert, tbs asn1.RawValue
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	if _, err := asn1.Unmarshal(cert.Bytes, &tbs); err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	rest := tbs.Bytes
	var el asn1.RawValue
	var err error
	if rest, err = asn1.Unmarshal(rest, &el); err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	fieldsToSkip := 5 // serial, signature, issuer, validity, subject
	if !(el.Class == asn1.ClassContextSpecific && el.Tag == 0) {
		fieldsToSkip-- // no explicit version; `el` was the serial number
	}
	for i := 0; i < fieldsToSkip; i++ {
		if rest, err = asn1.Unmarshal(rest, &el); err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
	}
	if _, err = asn1.Unmarshal(rest, &el); err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return parseSPKI(el.FullBytes)
}

func mldsaParams(name string) mldsa.Parameters {
	switch name {
	case "ML-DSA-44":
		return mldsa.MLDSA44()
	case "ML-DSA-65":
		return mldsa.MLDSA65()
	default:
		return mldsa.MLDSA87()
	}
}

// mlkemPublicFromSeed expands a 64-byte seed into the encapsulation key,
// using the standard library where it has the parameter set.
func mlkemPublicFromSeed(ps *mlkemParams, seed []byte) ([]byte, error) {
	switch ps.k {
	case 2:
		return mlkemEncapsulationKeyFromSeed(2, seed)
	case 3:
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ps.name, err)
		}
		return dk.EncapsulationKey().Bytes(), nil
	case 4:
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ps.name, err)
		}
		return dk.EncapsulationKey().Bytes(), nil
	}
	return nil, fmt.Errorf("%s: unsupported parameter set", ps.name)
}

// keyToJWK renders any supported key object as a JWK.
func keyToJWK(key any, publicOnly bool) (*jwk.Key, error) {
	k := jwk.New()
	switch v := key.(type) {
	case *rsa.PrivateKey:
		rsaPublic(k, &v.PublicKey)
		if !publicOnly {
			if v.Precomputed.Dp == nil {
				v.Precompute()
			}
			if len(v.Primes) != 2 {
				return nil, fmt.Errorf("RSA: multi-prime keys (%d primes) cannot be expressed as a JWK", len(v.Primes))
			}
			k.SetBytes("d", v.D.Bytes())
			k.SetBytes("p", v.Primes[0].Bytes())
			k.SetBytes("q", v.Primes[1].Bytes())
			k.SetBytes("dp", v.Precomputed.Dp.Bytes())
			k.SetBytes("dq", v.Precomputed.Dq.Bytes())
			k.SetBytes("qi", v.Precomputed.Qinv.Bytes())
		}
	case *rsa.PublicKey:
		rsaPublic(k, v)

	case *ecdsa.PrivateKey:
		size, err := ecPublic(k, &v.PublicKey)
		if err != nil {
			return nil, err
		}
		if !publicOnly {
			k.SetBytes("d", v.D.FillBytes(make([]byte, size)))
		}
	case *ecdsa.PublicKey:
		if _, err := ecPublic(k, v); err != nil {
			return nil, err
		}

	case ed25519.PrivateKey:
		k.Set("kty", "OKP").Set("crv", "Ed25519").SetBytes("x", v.Public().(ed25519.PublicKey))
		if !publicOnly {
			k.SetBytes("d", v.Seed())
		}
	case ed25519.PublicKey:
		k.Set("kty", "OKP").Set("crv", "Ed25519").SetBytes("x", v)

	case *ecdh.PrivateKey:
		if v.Curve() != ecdh.X25519() {
			return nil, fmt.Errorf("unsupported ECDH curve %v", v.Curve())
		}
		k.Set("kty", "OKP").Set("crv", "X25519").SetBytes("x", v.PublicKey().Bytes())
		if !publicOnly {
			k.SetBytes("d", v.Bytes())
		}
	case *ecdh.PublicKey:
		if v.Curve() != ecdh.X25519() {
			return nil, fmt.Errorf("unsupported ECDH curve %v", v.Curve())
		}
		k.Set("kty", "OKP").Set("crv", "X25519").SetBytes("x", v.Bytes())

	case *okp448Key:
		k.Set("kty", "OKP").Set("crv", v.crv).SetBytes("x", v.pub)
		if !publicOnly && v.priv != nil {
			k.SetBytes("d", v.priv)
		}

	case *mldsa.PrivateKey:
		pub := v.PublicKey()
		k.Set("kty", "AKP").Set("alg", pub.Parameters().String()).SetBytes("pub", pub.Bytes())
		if !publicOnly {
			k.SetBytes("priv", v.Bytes())
		}
	case *mldsa.PublicKey:
		k.Set("kty", "AKP").Set("alg", v.Parameters().String()).SetBytes("pub", v.Bytes())

	case *mlkemKey:
		if v.pub == nil {
			return nil, fmt.Errorf("%s: no public key available", v.params.name)
		}
		k.Set("kty", "AKP").Set("alg", v.params.name).SetBytes("pub", v.pub)
		if !publicOnly {
			if v.seed == nil && v.expanded != nil {
				return nil, fmt.Errorf("%s: private key is in expanded-only form with no seed; the JWK \"priv\" member must be the 64-byte seed. "+
					"Use -pub to emit the public key only", v.params.name)
			}
			if v.seed != nil {
				k.SetBytes("priv", v.seed)
			}
		}

	case *slhdsaKey:
		k.Set("kty", "AKP").Set("alg", v.params.name).SetBytes("pub", v.pub)
		if !publicOnly && v.priv != nil {
			k.SetBytes("priv", v.priv)
		}

	default:
		return nil, fmt.Errorf("unsupported key type %T", key)
	}
	return k, nil
}

func rsaPublic(k *jwk.Key, pub *rsa.PublicKey) {
	k.Set("kty", "RSA").SetBytes("n", pub.N.Bytes()).SetBytes("e", big.NewInt(int64(pub.E)).Bytes())
}

func ecPublic(k *jwk.Key, pub *ecdsa.PublicKey) (int, error) {
	name := pub.Curve.Params().Name
	switch name {
	case "P-256", "P-384", "P-521":
	default:
		return 0, fmt.Errorf("unsupported elliptic curve %q", name)
	}
	size := (pub.Curve.Params().BitSize + 7) / 8
	k.Set("kty", "EC").Set("crv", name).
		SetBytes("x", pub.X.FillBytes(make([]byte, size))).
		SetBytes("y", pub.Y.FillBytes(make([]byte, size)))
	return size, nil
}
