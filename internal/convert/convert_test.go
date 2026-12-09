package convert

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/georgecodes/pem-jwk-pq/internal/jwk"
)

const testdata = "../../testdata"

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(testdata, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodePEM(t *testing.T, data []byte) *pem.Block {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("no PEM block")
	}
	return block
}

func toJWK(t *testing.T, name string, opts Options) *jwk.Key {
	t.Helper()
	k, err := PEMToJWK(decodePEM(t, readFixture(t, name)), opts)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return k
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "priv"}

func stripPrivate(k *jwk.Key) *jwk.Key {
	out := jwk.New()
	for _, m := range k.Members() {
		private := false
		for _, p := range privateMembers {
			if m.Key == p {
				private = true
			}
		}
		if !private {
			out.Set(m.Key, m.Value)
		}
	}
	return out
}

// Every <name>.priv.pem must produce the same public members as the
// OpenSSL-generated <name>.pub.pem. This is the oracle for derived public keys
// (ML-DSA, ML-KEM, Ed448, X448 ...).
func TestPublicKeyMatchesOpenSSL(t *testing.T) {
	privs, _ := filepath.Glob(filepath.Join(testdata, "*.priv.pem"))
	if len(privs) == 0 {
		t.Fatal("no fixtures")
	}
	for _, p := range privs {
		name := filepath.Base(p)
		pubName := strings.TrimSuffix(name, ".priv.pem")
		pubName = strings.TrimSuffix(pubName, ".sec1")
		pubName = strings.TrimSuffix(pubName, ".pkcs1")
		pubName = strings.TrimSuffix(pubName, ".seed")
		pubName += ".pub.pem"
		if _, err := os.Stat(filepath.Join(testdata, pubName)); err != nil {
			continue
		}
		t.Run(name, func(t *testing.T) {
			priv := toJWK(t, name, Options{})
			pub := toJWK(t, pubName, Options{})
			pubOnly := toJWK(t, name, Options{PublicOnly: true})
			if got, want := mustJSON(t, stripPrivate(priv)), mustJSON(t, pub); got != want {
				t.Errorf("public part of private key differs from public key fixture\n got %s\nwant %s", got, want)
			}
			if got, want := mustJSON(t, pubOnly), mustJSON(t, pub); got != want {
				t.Errorf("PublicOnly output differs from public key fixture\n got %s\nwant %s", got, want)
			}
			for _, m := range privateMembers {
				if pubOnly.Has(m) {
					t.Errorf("PublicOnly output still has %q", m)
				}
			}
		})
	}
}

// PEM -> JWK -> PEM must reproduce the exact DER for every fixture already in
// the canonical (PKCS#8 / SPKI, seed-only) form, and must at least reproduce
// the same JWK for the rest.
func TestRoundTrip(t *testing.T) {
	notCanonical := map[string]bool{
		"ec-P-256.sec1.priv.pem": true, // SEC1 -> PKCS#8
		"rsa2048.pkcs1.priv.pem": true, // PKCS#1 -> PKCS#8
		"rsa2048.pkcs1.pub.pem":  true,
		"ML-DSA-44.priv.pem":     true, // OpenSSL default is seed+expanded -> seed only
		"ML-DSA-65.priv.pem":     true,
		"ML-DSA-87.priv.pem":     true,
		"ML-KEM-512.priv.pem":    true,
		"ML-KEM-768.priv.pem":    true,
		"ML-KEM-1024.priv.pem":   true,
	}
	skip := map[string]bool{
		"ML-DSA-44.expanded.priv.pem":  true, // cannot be converted (tested below)
		"ML-KEM-768.expanded.priv.pem": true,
	}
	files, _ := filepath.Glob(filepath.Join(testdata, "*.pem"))
	for _, f := range files {
		name := filepath.Base(f)
		if skip[name] {
			continue
		}
		t.Run(name, func(t *testing.T) {
			orig := decodePEM(t, readFixture(t, name))
			k, err := PEMToJWK(orig, Options{})
			if err != nil {
				t.Fatal(err)
			}
			back, err := JWKToPEM(k, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if !notCanonical[name] {
				if back.Type != orig.Type || !bytes.Equal(back.Bytes, orig.Bytes) {
					t.Fatalf("DER round trip differs (type %s -> %s)", orig.Type, back.Type)
				}
			}
			again, err := PEMToJWK(back, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if mustJSON(t, again) != mustJSON(t, k) {
				t.Fatalf("JWK round trip differs\n%s\n%s", mustJSON(t, k), mustJSON(t, again))
			}
		})
	}
}

// ML-DSA-44 example from RFC 9964 Appendix A.1 (all-zero seed), including
// its kid, which is the RFC 7638 thumbprint.
func TestRFC9964Example(t *testing.T) {
	keys, err := jwk.Parse(readFixture(t, "rfc9964-mldsa44.jwk"))
	if err != nil {
		t.Fatal(err)
	}
	want := keys[0]
	if tp, _ := want.Thumbprint(); tp != want.String("kid") {
		t.Errorf("thumbprint %s, want kid %s", tp, want.String("kid"))
	}

	block, err := JWKToPEM(want, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := PEMToJWK(block, Options{AddKid: true})
	if err != nil {
		t.Fatal(err)
	}
	// Reorder to match the RFC's member order for comparison.
	ordered := jwk.New()
	for _, m := range want.Members() {
		v, ok := got.Get(m.Key)
		if !ok {
			t.Fatalf("missing member %q", m.Key)
		}
		ordered.Set(m.Key, v)
	}
	if mustJSON(t, ordered) != mustJSON(t, want) {
		t.Fatalf("mismatch\n got %s\nwant %s", mustJSON(t, ordered), mustJSON(t, want))
	}

	// A JWK carrying only the seed must expand to the same public key.
	seedOnly := jwk.New().Set("kty", "AKP").Set("alg", "ML-DSA-44").Set("priv", want.String("priv"))
	block, err = JWKToPEM(seedOnly, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, err = PEMToJWK(block, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got.String("pub") != want.String("pub") {
		t.Fatal("public key derived from seed-only JWK differs from RFC example")
	}

	// A mismatched pub must be rejected.
	bad := jwk.New().Set("kty", "AKP").Set("alg", "ML-DSA-44").Set("priv", want.String("priv")).Set("pub", want.String("pub")[:10]+"A"+want.String("pub")[11:])
	if _, err := JWKToPEM(bad, Options{}); err == nil {
		t.Fatal("expected error for mismatched pub")
	}
}

func TestEd448RFC8032Vector(t *testing.T) {
	priv, _ := hex.DecodeString("6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b")
	want, _ := hex.DecodeString("5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180")
	got, err := ed448Public(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
}

func TestX448RFC7748Vector(t *testing.T) {
	priv, _ := hex.DecodeString("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b")
	want, _ := hex.DecodeString("9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0")
	got, err := x448Public(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
}

func TestRFC7638Thumbprint(t *testing.T) {
	k := jwk.New().Set("kty", "RSA").
		Set("n", "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw").
		Set("e", "AQAB").Set("alg", "RS256").Set("kid", "2011-04-29")
	got, err := k.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	if want := "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"; got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestRSAPrimeRecovery(t *testing.T) {
	k := toJWK(t, "rsa2048.priv.pem", Options{})
	for _, m := range []string{"p", "q", "dp", "dq", "qi"} {
		k.Delete(m)
	}
	block, err := JWKToPEM(k, Options{})
	if err != nil {
		t.Fatal(err)
	}
	orig := decodePEM(t, readFixture(t, "rsa2048.priv.pem"))
	if !bytes.Equal(block.Bytes, orig.Bytes) {
		t.Fatal("recovered key differs from original")
	}
}

func TestTraditionalOutput(t *testing.T) {
	rsaK := toJWK(t, "rsa2048.priv.pem", Options{})
	block, err := JWKToPEM(rsaK, Options{Traditional: true})
	if err != nil {
		t.Fatal(err)
	}
	if block.Type != "RSA PRIVATE KEY" || !bytes.Equal(block.Bytes, decodePEM(t, readFixture(t, "rsa2048.pkcs1.priv.pem")).Bytes) {
		t.Errorf("RSA traditional output differs from OpenSSL PKCS#1 fixture (type %s)", block.Type)
	}
	block, err = JWKToPEM(rsaK, Options{Traditional: true, PublicOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if block.Type != "RSA PUBLIC KEY" || !bytes.Equal(block.Bytes, decodePEM(t, readFixture(t, "rsa2048.pkcs1.pub.pem")).Bytes) {
		t.Errorf("RSA traditional public output differs (type %s)", block.Type)
	}

	ecK := toJWK(t, "ec-P-256.sec1.priv.pem", Options{})
	block, err = JWKToPEM(ecK, Options{Traditional: true})
	if err != nil {
		t.Fatal(err)
	}
	if block.Type != "EC PRIVATE KEY" || !bytes.Equal(block.Bytes, decodePEM(t, readFixture(t, "ec-P-256.sec1.priv.pem")).Bytes) {
		t.Errorf("EC traditional output differs from OpenSSL SEC1 fixture (type %s)", block.Type)
	}
}

func TestExtrasAndKid(t *testing.T) {
	k := toJWK(t, "ML-DSA-65.priv.pem", Options{
		AddKid: true,
		Extras: []jwk.Member{{Key: "use", Value: "sig"}, {Key: "key_ops", Value: []any{"sign"}}},
	})
	if k.String("use") != "sig" || !k.Has("key_ops") || k.String("kid") == "" {
		t.Fatalf("extras/kid missing: %s", mustJSON(t, k))
	}
	tp, _ := k.Thumbprint()
	if k.String("kid") != tp {
		t.Fatal("kid is not the thumbprint")
	}
	// Member order: kty, alg, pub, priv, then extras.
	var order []string
	for _, m := range k.Members() {
		order = append(order, m.Key)
	}
	if strings.Join(order, ",") != "kty,alg,pub,priv,use,key_ops,kid" {
		t.Fatalf("unexpected member order %v", order)
	}

	// An explicit kid is used verbatim and takes precedence over -thumbprint
	// and over a kid supplied via extras.
	k = toJWK(t, "ec-P-256.pub.pem", Options{Kid: "my-key", AddKid: true, Extras: []jwk.Member{{Key: "kid", Value: "other"}}})
	if k.String("kid") != "my-key" {
		t.Fatalf("kid = %q, want my-key", k.String("kid"))
	}
	k = toJWK(t, "ec-P-256.pub.pem", Options{})
	if k.Has("kid") {
		t.Fatal("kid should be absent by default")
	}
}

func TestErrors(t *testing.T) {
	cases := []struct {
		name string
		opts Options
		want string
	}{
		{"ML-DSA-44.expanded.priv.pem", Options{}, "expanded-only"},
		{"ML-DSA-44.expanded.priv.pem", Options{PublicOnly: true}, "expanded-only"},
		{"ML-KEM-768.expanded.priv.pem", Options{}, "expanded-only"},
	}
	for _, c := range cases {
		_, err := PEMToJWK(decodePEM(t, readFixture(t, c.name)), c.opts)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}

	// Expanded-only ML-KEM still yields a public key with -pub.
	k, err := PEMToJWK(decodePEM(t, readFixture(t, "ML-KEM-768.expanded.priv.pem")), Options{PublicOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if k.String("alg") != "ML-KEM-768" || !k.Has("pub") || k.Has("priv") {
		t.Fatalf("unexpected %s", mustJSON(t, k))
	}

	jwkCases := []struct {
		in   string
		want string
	}{
		{`{"kty":"oct","k":"AAAA"}`, "no PEM representation"},
		{`{"kty":"AKP","pub":"AAAA"}`, `"alg" is required`},
		{`{"kty":"AKP","alg":"ML-DSA-44","priv":"AAAA"}`, "32-byte seed"},
		{`{"kty":"EC","crv":"P-256","x":"AAAA","y":"AAAA"}`, "32 bytes"},
		{`{"kty":"OKP","crv":"Ed25519","x":"AAAA"}`, "32 bytes"},
		{`{"crv":"Ed25519","x":"AAAA"}`, `no "kty"`},
		{`not json`, "neither PEM"},
		{"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n", "encrypted"},
	}
	for _, c := range jwkCases {
		_, err := Convert([]byte(c.in), Options{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.in, err, c.want)
		}
	}
}

func TestMultiBlockAndSet(t *testing.T) {
	input := append(readFixture(t, "ML-DSA-44.priv.pem"), readFixture(t, "ec-P-256.pub.pem")...)
	out, err := Convert(input, Options{Compact: true})
	if err != nil {
		t.Fatal(err)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(out, &set); err != nil || len(set.Keys) != 2 {
		t.Fatalf("expected a 2-key JWK Set, got %s", out)
	}
	pems, err := Convert(out, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(pems), "-----BEGIN "); n != 2 {
		t.Fatalf("expected 2 PEM blocks, got %d:\n%s", n, pems)
	}
	if !strings.Contains(string(pems), "BEGIN PRIVATE KEY") || !strings.Contains(string(pems), "BEGIN PUBLIC KEY") {
		t.Fatalf("unexpected block types:\n%s", pems)
	}
}

func TestSLHDSADoubleWrappedTolerated(t *testing.T) {
	// Some early implementations wrapped the raw SLH-DSA key in a second
	// OCTET STRING; make sure we accept it and emit the RFC 9814 form.
	k := toJWK(t, "SLH-DSA-SHA2-128s.priv.pem", Options{})
	priv, _ := k.Bytes("priv")
	inner := append([]byte{0x04, byte(len(priv))}, priv...)
	der, err := marshalPKCS8(slhdsaByName("SLH-DSA-SHA2-128s").oid, inner)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PEMToJWK(&pem.Block{Type: "PRIVATE KEY", Bytes: der}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if mustJSON(t, got) != mustJSON(t, k) {
		t.Fatal("double-wrapped SLH-DSA key decoded differently")
	}
}

// The local ML-KEM key derivation must agree with the standard library for
// the parameter sets it implements, across random seeds.
func TestMLKEMKeygenMatchesStdlib(t *testing.T) {
	for i := 0; i < 20; i++ {
		seed := make([]byte, 64)
		rand.Read(seed)
		for _, k := range []int{3, 4} {
			ps := mlkemSets[k-2]
			want, err := mlkemPublicFromSeed(&ps, seed)
			if err != nil {
				t.Fatal(err)
			}
			got, err := mlkemEncapsulationKeyFromSeed(k, seed)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("ML-KEM k=%d: local keygen disagrees with crypto/mlkem", k)
			}
		}
	}
}
