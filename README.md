# pem-jwk-pq

Convert keys between PEM and JWK in either direction, including the
post-quantum algorithms that trip up `pem-jwk`: **ML-DSA**, **ML-KEM** and
**SLH-DSA**. A single static binary with no dependencies outside the Go
standard library (ML-KEM-512, which the standard library omits, is derived
locally and cross-checked against it in the tests).

```sh
$ pem-jwk-pq key.pem        # PEM  -> JWK
$ pem-jwk-pq key.jwk        # JWK  -> PEM (also accepts a JWK Set)
$ cat key.pem | pem-jwk-pq  # stdin works too
```

The direction is detected from the input. One PEM block yields one JWK;
several blocks yield a JWK Set (`{"keys": [...]}`), and a JWK Set yields one
PEM block per key.

## Supported algorithms

| `kty` | Algorithms | PEM forms | Spec |
|-------|------------|-----------|------|
| `AKP` | ML-DSA-44 / 65 / 87 | PKCS#8 (seed, seed+expanded), SPKI | RFC 9964, RFC 9881 |
| `AKP` | ML-KEM-512 / 768 / 1024 | PKCS#8 (seed, seed+expanded), SPKI | draft-ietf-jose-pqc-kem, RFC 9935 |
| `AKP` | SLH-DSA-SHA2-\*, SLH-DSA-SHAKE-\* (all 12 sets) | PKCS#8, SPKI | draft-ietf-cose-sphincs-plus, RFC 9814 |
| `RSA` | RSA | PKCS#8, SPKI, PKCS#1 (`RSA PRIVATE KEY` / `RSA PUBLIC KEY`) | RFC 7518 |
| `EC`  | P-256, P-384, P-521 | PKCS#8, SPKI, SEC1 (`EC PRIVATE KEY`) | RFC 7518 |
| `OKP` | Ed25519, Ed448, X25519, X448 | PKCS#8, SPKI | RFC 8037 |

An X.509 `CERTIFICATE` block is accepted too; its public key is converted.

For `AKP` keys the JWK `priv` member is the **seed**, as RFC 9964 requires
(32 bytes for ML-DSA, 64 bytes `d || z` for ML-KEM) and `pub` is the raw
public key. SLH-DSA has no seed form: `priv` is the 4n-byte private key and
`pub` is `PK.seed || PK.root`. When writing PEM, private keys are emitted in
the seed-only form RFC 9881 recommends; OpenSSL 3.5+ reads them.

The ML-KEM and SLH-DSA JOSE mappings are still Internet-Drafts. The `alg`
values used here are the ones in the current drafts and may change before
publication.

## Options

```
-pub           emit the public key only
-kid value     set "kid" to this value (PEM -> JWK)
-thumbprint    set "kid" to the key's RFC 7638 thumbprint (PEM -> JWK)
-add k=v       extra JWK member; repeatable, JSON values accepted (PEM -> JWK)
-compact       single-line JSON (PEM -> JWK)
-traditional   PKCS#1 / SEC1 PEM for RSA and EC instead of PKCS#8 (JWK -> PEM)
-o file        write to file instead of stdout
```

```sh
# Public JWK with a thumbprint kid and use=sig, from an ML-DSA private key
$ pem-jwk-pq -pub -thumbprint -add use=sig mldsa65.pem
{
  "kty": "AKP",
  "alg": "ML-DSA-65",
  "pub": "…",
  "use": "sig",
  "kid": "…"
}

# Or name the key yourself
$ pem-jwk-pq -kid signing-2026 mldsa65.pem

# Back to PEM, in the pem-jwk style PKCS#1 form for RSA
$ pem-jwk-pq -traditional rsa.jwk
-----BEGIN RSA PRIVATE KEY-----
```

## Limitations

- **Expanded-only ML-DSA keys** (`priv-only` in OpenSSL terms) cannot be
  converted: a JWK must carry the seed, and the public key cannot be
  recovered from the expanded key without reimplementing ML-DSA. Re-export
  the key with the seed included.
- **Expanded-only ML-KEM keys** convert with `-pub` only (the public key is
  embedded in the expanded key, the seed is not).
- Encrypted PEM is not supported. Decrypt with `openssl pkey` first.
- `secp256k1`, `oct` keys and multi-prime RSA are not supported.

## Install

Prebuilt binaries for macOS, Linux and Windows (amd64 and arm64) are on the
[releases page](https://github.com/georgecodes/pem-jwk-pq/releases), with a
`checksums.txt` alongside. Or, with Go 1.26 or later:

```sh
go install github.com/georgecodes/pem-jwk-pq@latest
```

## Build

From a checkout:

```sh
make build         # ./pem-jwk-pq for this machine
make dist          # static binaries for macOS, Linux and Windows in ./dist
make test
```

Test fixtures in `testdata/` were generated with OpenSSL 3.6 and serve as
the interoperability oracle: every private key must yield the same public key
OpenSSL derives, and canonical PEM must round-trip byte for byte. The RFC 9964
example key, the RFC 8032 Ed448 and RFC 7748 X448 vectors, and the RFC 7638
thumbprint example are also checked.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
