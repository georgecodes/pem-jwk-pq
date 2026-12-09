package convert

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/georgecodes/pem-jwk-pq/internal/jwk"
)

// Direction is the detected conversion direction.
type Direction int

const (
	Unknown Direction = iota
	ToJWK             // input is PEM
	ToPEM             // input is JWK / JWK Set
)

// Detect sniffs the input to decide which way to convert.
func Detect(input []byte) Direction {
	trimmed := bytes.TrimSpace(input)
	switch {
	case bytes.Contains(trimmed, []byte("-----BEGIN ")):
		return ToJWK
	case len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['):
		return ToPEM
	}
	return Unknown
}

// Convert auto-detects the input format and converts it.
//
// PEM input with one block yields a single JWK; several blocks yield a JWK Set.
// JWK or JWK Set input yields one PEM block per key.
func Convert(input []byte, opts Options) ([]byte, error) {
	switch Detect(input) {
	case ToJWK:
		return pemToJWKs(input, opts)
	case ToPEM:
		return jwksToPEM(input, opts)
	}
	return nil, errors.New("input is neither PEM (-----BEGIN ...) nor JSON")
}

func pemToJWKs(input []byte, opts Options) ([]byte, error) {
	var keys []*jwk.Key
	rest := input
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		k, err := PEMToJWK(block, opts)
		if err != nil {
			return nil, fmt.Errorf("block %d (%s): %w", len(keys)+1, block.Type, err)
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("no PEM blocks found")
	}
	var v any = keys[0]
	if len(keys) > 1 {
		v = struct {
			Keys []*jwk.Key `json:"keys"`
		}{keys}
	}
	if opts.Compact {
		return json.Marshal(v)
	}
	return json.MarshalIndent(v, "", "  ")
}

func jwksToPEM(input []byte, opts Options) ([]byte, error) {
	keys, err := jwk.Parse(input)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for i, k := range keys {
		block, err := JWKToPEM(k, opts)
		if err != nil {
			if len(keys) > 1 {
				return nil, fmt.Errorf("keys[%d]: %w", i, err)
			}
			return nil, err
		}
		if err := pem.Encode(&out, block); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}
