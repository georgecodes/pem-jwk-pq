// Package jwk holds a minimal, order-preserving JSON Web Key model.
package jwk

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// Member is a single JWK member (name/value pair).
type Member struct {
	Key   string
	Value any
}

// Key is an ordered JSON object representing a JWK.
type Key struct {
	members []Member
}

// New returns an empty key.
func New() *Key { return &Key{} }

// Set adds or replaces a member, preserving insertion order.
func (k *Key) Set(name string, v any) *Key {
	for i := range k.members {
		if k.members[i].Key == name {
			k.members[i].Value = v
			return k
		}
	}
	k.members = append(k.members, Member{name, v})
	return k
}

// SetBytes sets a member to the base64url (unpadded) encoding of b.
func (k *Key) SetBytes(name string, b []byte) *Key {
	return k.Set(name, B64(b))
}

// Delete removes a member if present.
func (k *Key) Delete(name string) {
	for i := range k.members {
		if k.members[i].Key == name {
			k.members = append(k.members[:i], k.members[i+1:]...)
			return
		}
	}
}

// Has reports whether the member exists.
func (k *Key) Has(name string) bool {
	_, ok := k.Get(name)
	return ok
}

// Get returns a member's value.
func (k *Key) Get(name string) (any, bool) {
	for _, m := range k.members {
		if m.Key == name {
			return m.Value, true
		}
	}
	return nil, false
}

// String returns a member as a string, or "" if absent or not a string.
func (k *Key) String(name string) string {
	v, _ := k.Get(name)
	s, _ := v.(string)
	return s
}

// Bytes base64url-decodes a string member. Missing members yield (nil, nil).
func (k *Key) Bytes(name string) ([]byte, error) {
	v, ok := k.Get(name)
	if !ok {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok {
		return nil, fmt.Errorf("jwk: member %q is not a string", name)
	}
	b, err := B64Decode(s)
	if err != nil {
		return nil, fmt.Errorf("jwk: member %q: %w", name, err)
	}
	return b, nil
}

// MustBytes is like Bytes but errors if the member is missing.
func (k *Key) MustBytes(name string) ([]byte, error) {
	if !k.Has(name) {
		return nil, fmt.Errorf("jwk: required member %q is missing", name)
	}
	return k.Bytes(name)
}

// Members returns the members in order.
func (k *Key) Members() []Member { return k.members }

// MarshalJSON writes the members in insertion order.
func (k *Key) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, m := range k.members {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, err := json.Marshal(m.Key)
		if err != nil {
			return nil, err
		}
		vb, err := json.Marshal(m.Value)
		if err != nil {
			return nil, fmt.Errorf("jwk: member %q: %w", m.Key, err)
		}
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(vb)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// UnmarshalJSON reads an object, preserving member order.
func (k *Key) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != json.Delim('{') {
		return errors.New("jwk: expected a JSON object")
	}
	k.members = nil
	for dec.More() {
		nameTok, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := nameTok.(string)
		if !ok {
			return errors.New("jwk: malformed object key")
		}
		var v any
		if err := dec.Decode(&v); err != nil {
			return err
		}
		k.Set(name, v)
	}
	if _, err := dec.Token(); err != nil { // closing brace
		return err
	}
	return nil
}

// Parse decodes either a single JWK or a JWK Set ({"keys":[...]}) and returns
// the keys in order.
func Parse(data []byte) ([]*Key, error) {
	var probe struct {
		Keys *json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("jwk: invalid JSON: %w", err)
	}
	if probe.Keys != nil {
		var raws []json.RawMessage
		if err := json.Unmarshal(*probe.Keys, &raws); err != nil {
			return nil, fmt.Errorf("jwk: \"keys\" must be an array: %w", err)
		}
		if len(raws) == 0 {
			return nil, errors.New("jwk: key set is empty")
		}
		keys := make([]*Key, 0, len(raws))
		for i, r := range raws {
			k := New()
			if err := json.Unmarshal(r, k); err != nil {
				return nil, fmt.Errorf("jwk: keys[%d]: %w", i, err)
			}
			keys = append(keys, k)
		}
		return keys, nil
	}
	k := New()
	if err := json.Unmarshal(data, k); err != nil {
		return nil, err
	}
	return []*Key{k}, nil
}

// thumbprintMembers lists the RFC 7638 / RFC 8037 / RFC 9964 required members
// per key type.
var thumbprintMembers = map[string][]string{
	"RSA": {"e", "kty", "n"},
	"EC":  {"crv", "kty", "x", "y"},
	"OKP": {"crv", "kty", "x"},
	"AKP": {"alg", "kty", "pub"},
	"oct": {"k", "kty"},
}

// Thumbprint computes the RFC 7638 SHA-256 JWK thumbprint, base64url-encoded.
func (k *Key) Thumbprint() (string, error) {
	kty := k.String("kty")
	names, ok := thumbprintMembers[kty]
	if !ok {
		return "", fmt.Errorf("jwk: no thumbprint definition for kty %q", kty)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, n := range names {
		v, ok := k.Get(n)
		if !ok {
			return "", fmt.Errorf("jwk: thumbprint requires member %q", n)
		}
		if i > 0 {
			buf.WriteByte(',')
		}
		nb, _ := json.Marshal(n)
		vb, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		buf.Write(nb)
		buf.WriteByte(':')
		buf.Write(vb)
	}
	buf.WriteByte('}')
	sum := sha256.Sum256(buf.Bytes())
	return B64(sum[:]), nil
}

// B64 is unpadded base64url.
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// B64Decode accepts unpadded or padded base64url.
func B64Decode(s string) ([]byte, error) {
	s = string(bytes.TrimRight([]byte(s), "="))
	return base64.RawURLEncoding.DecodeString(s)
}
