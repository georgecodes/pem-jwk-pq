package convert

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// Algorithm identifiers and raw key sizes for key types the Go standard
// library does not (fully) model. Sources: RFC 9881 (ML-DSA), RFC 9814
// (SLH-DSA), draft-ietf-lamps-kyber-certificates / RFC 9935 (ML-KEM),
// RFC 8410 (Ed448 / X448).

var (
	oidMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

	oidMLKEM512  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	oidMLKEM768  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

	oidX448  = asn1.ObjectIdentifier{1, 3, 101, 111}
	oidEd448 = asn1.ObjectIdentifier{1, 3, 101, 113}
)

// mlkemParams describes an ML-KEM parameter set (FIPS 203).
type mlkemParams struct {
	name    string
	oid     asn1.ObjectIdentifier
	k       int // module rank: 2, 3, 4
	ekSize  int // 384k + 32
	dkSize  int // 768k + 96
	seedLen int // always 64 (d || z)
}

var mlkemSets = []mlkemParams{
	{"ML-KEM-512", oidMLKEM512, 2, 800, 1632, 64},
	{"ML-KEM-768", oidMLKEM768, 3, 1184, 2400, 64},
	{"ML-KEM-1024", oidMLKEM1024, 4, 1568, 3168, 64},
}

// mldsaExpanded gives the expanded private key size per ML-DSA parameter set,
// used only to produce precise error messages.
var mldsaExpanded = map[string]int{"ML-DSA-44": 2560, "ML-DSA-65": 4032, "ML-DSA-87": 4896}

func mldsaNameByOID(oid asn1.ObjectIdentifier) string {
	switch {
	case oid.Equal(oidMLDSA44):
		return "ML-DSA-44"
	case oid.Equal(oidMLDSA65):
		return "ML-DSA-65"
	case oid.Equal(oidMLDSA87):
		return "ML-DSA-87"
	}
	return ""
}

func mlkemByOID(oid asn1.ObjectIdentifier) *mlkemParams {
	for i := range mlkemSets {
		if mlkemSets[i].oid.Equal(oid) {
			return &mlkemSets[i]
		}
	}
	return nil
}

func mlkemByName(name string) *mlkemParams {
	for i := range mlkemSets {
		if mlkemSets[i].name == name {
			return &mlkemSets[i]
		}
	}
	return nil
}

// slhdsaParams describes an SLH-DSA parameter set (FIPS 205).
type slhdsaParams struct {
	name string
	oid  asn1.ObjectIdentifier
	n    int // security parameter: priv = 4n bytes, pub = 2n bytes
}

var slhdsaSets = func() []slhdsaParams {
	names := []struct {
		name string
		n    int
	}{
		{"SLH-DSA-SHA2-128s", 16}, {"SLH-DSA-SHA2-128f", 16},
		{"SLH-DSA-SHA2-192s", 24}, {"SLH-DSA-SHA2-192f", 24},
		{"SLH-DSA-SHA2-256s", 32}, {"SLH-DSA-SHA2-256f", 32},
		{"SLH-DSA-SHAKE-128s", 16}, {"SLH-DSA-SHAKE-128f", 16},
		{"SLH-DSA-SHAKE-192s", 24}, {"SLH-DSA-SHAKE-192f", 24},
		{"SLH-DSA-SHAKE-256s", 32}, {"SLH-DSA-SHAKE-256f", 32},
	}
	out := make([]slhdsaParams, len(names))
	for i, e := range names {
		// RFC 9814: id-slh-dsa-sha2-128s = 2.16.840.1.101.3.4.3.20 ... shake-256f = .31
		out[i] = slhdsaParams{e.name, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20 + i}, e.n}
	}
	return out
}()

func slhdsaByOID(oid asn1.ObjectIdentifier) *slhdsaParams {
	for i := range slhdsaSets {
		if slhdsaSets[i].oid.Equal(oid) {
			return &slhdsaSets[i]
		}
	}
	return nil
}

func slhdsaByName(name string) *slhdsaParams {
	for i := range slhdsaSets {
		if slhdsaSets[i].name == name {
			return &slhdsaSets[i]
		}
	}
	return nil
}

// ---- Key types not modelled by the standard library ----

// mlkemKey is an ML-KEM key. Seed is nil for public keys and for expanded-only
// private keys (whose seed cannot be recovered).
type mlkemKey struct {
	params   *mlkemParams
	seed     []byte // d || z, 64 bytes, or nil
	expanded []byte // decapsulation key, or nil
	pub      []byte // encapsulation key
}

// slhdsaKey is an SLH-DSA key. priv is nil for public keys.
type slhdsaKey struct {
	params *slhdsaParams
	priv   []byte // SK.seed || SK.prf || PK.seed || PK.root (4n)
	pub    []byte // PK.seed || PK.root (2n)
}

// okp448Key is an Ed448 or X448 key (RFC 8032 / RFC 7748). priv is nil for
// public keys.
type okp448Key struct {
	crv  string // "Ed448" or "X448"
	priv []byte // 57 (Ed448) or 56 (X448) bytes
	pub  []byte // 57 (Ed448) or 56 (X448) bytes
}

// ---- ASN.1 structures ----

// pkcs8 mirrors OneAsymmetricKey (RFC 5958).
type pkcs8 struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue  `asn1:"optional,tag:0"`
	PublicKey  asn1.BitString `asn1:"optional,explicit,tag:1"`
}

// spki mirrors SubjectPublicKeyInfo (RFC 5280).
type spki struct {
	Algo      pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// pqPrivateKey is the decoded form of the ML-DSA / ML-KEM private key CHOICE:
//
//	seed [0] OCTET STRING | expandedKey OCTET STRING | both SEQUENCE { seed, expandedKey }
type pqPrivateKey struct {
	seed, expanded []byte
}

// parsePQPrivateKeyChoice decodes the CHOICE from the privateKey OCTET STRING
// contents. seedLen is the expected seed length (32 for ML-DSA, 64 for ML-KEM).
func parsePQPrivateKeyChoice(der []byte, seedLen int, alg string) (*pqPrivateKey, error) {
	if len(der) == 0 {
		return nil, fmt.Errorf("%s: empty private key", alg)
	}
	var rv asn1.RawValue
	rest, err := asn1.Unmarshal(der, &rv)
	if err != nil {
		return nil, fmt.Errorf("%s: malformed private key: %w", alg, err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%s: trailing data after private key", alg)
	}
	out := &pqPrivateKey{}
	switch {
	case rv.Class == asn1.ClassContextSpecific && rv.Tag == 0 && !rv.IsCompound:
		out.seed = rv.Bytes
	case rv.Class == asn1.ClassUniversal && rv.Tag == asn1.TagOctetString:
		out.expanded = rv.Bytes
	case rv.Class == asn1.ClassUniversal && rv.Tag == asn1.TagSequence:
		var both struct {
			Seed     []byte
			Expanded []byte
		}
		if _, err := asn1.Unmarshal(der, &both); err != nil {
			return nil, fmt.Errorf("%s: malformed seed+expandedKey sequence: %w", alg, err)
		}
		out.seed, out.expanded = both.Seed, both.Expanded
	default:
		return nil, fmt.Errorf("%s: unrecognised private key encoding (tag %d class %d)", alg, rv.Tag, rv.Class)
	}
	if out.seed != nil && len(out.seed) != seedLen {
		return nil, fmt.Errorf("%s: seed is %d bytes, want %d", alg, len(out.seed), seedLen)
	}
	return out, nil
}

// marshalSeedChoice encodes `seed [0] IMPLICIT OCTET STRING`.
func marshalSeedChoice(seed []byte) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: seed})
}

func marshalPKCS8(oid asn1.ObjectIdentifier, privateKey []byte) ([]byte, error) {
	return asn1.Marshal(pkcs8{
		Version:    0,
		Algo:       pkix.AlgorithmIdentifier{Algorithm: oid},
		PrivateKey: privateKey,
	})
}

func marshalSPKI(oid asn1.ObjectIdentifier, pub []byte) ([]byte, error) {
	return asn1.Marshal(spki{
		Algo:      pkix.AlgorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: pub, BitLength: len(pub) * 8},
	})
}

var errNotHandled = errors.New("not handled")
