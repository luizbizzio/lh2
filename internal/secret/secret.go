// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package secret provides a byte container for passwords and similar values
// that refuses to print itself. Any accidental fmt, log or JSON output shows
// a redaction marker instead of the value.
package secret

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"log/slog"
)

// Redacted is what every formatting path prints instead of the value.
const Redacted = "[REDACTED]"

// Value holds sensitive bytes. The zero value is an empty secret.
type Value struct {
	b []byte
}

// New copies b into a new secret.
func New(b []byte) Value {
	c := make([]byte, len(b))
	copy(c, b)
	return Value{b: c}
}

// FromString copies s into a new secret.
func FromString(s string) Value { return New([]byte(s)) }

// Random returns a secret with the same shape v1 used for PFX passwords:
// base64 of n random bytes (v1: `openssl rand -base64 32`).
func Random(n int) (Value, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return Value{}, fmt.Errorf("generate random secret: %w", err)
	}
	enc := make([]byte, base64.StdEncoding.EncodedLen(n))
	base64.StdEncoding.Encode(enc, raw)
	Wipe(raw)
	return Value{b: enc}, nil
}

// Bytes returns a copy of the secret. Callers should Wipe it when done.
func (v Value) Bytes() []byte {
	c := make([]byte, len(v.b))
	copy(c, v.b)
	return c
}

// Reveal returns the secret as a string. Use only at the boundary where the
// value must be handed to another API (PFX encoder, Technitium API).
func (v Value) Reveal() string { return string(v.b) }

// Len reports the length in bytes.
func (v Value) Len() int { return len(v.b) }

// IsZero reports whether the secret is empty.
func (v Value) IsZero() bool { return len(v.b) == 0 }

// Equal compares in constant time.
func (v Value) Equal(o Value) bool {
	return subtle.ConstantTimeCompare(v.b, o.b) == 1
}

// Destroy overwrites the stored bytes. Go cannot guarantee that no other copy
// exists in memory (garbage collector moves, string conversions), so this is
// best effort only.
func (v *Value) Destroy() {
	Wipe(v.b)
	v.b = nil
}

// String implements fmt.Stringer.
func (Value) String() string { return Redacted }

// GoString implements fmt.GoStringer so %#v is redacted too.
func (Value) GoString() string { return "secret.Value{" + Redacted + "}" }

// Format implements fmt.Formatter so every verb (%s, %v, %x, %q...) is redacted.
func (Value) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// MarshalJSON implements json.Marshaler.
func (Value) MarshalJSON() ([]byte, error) { return []byte(`"` + Redacted + `"`), nil }

// MarshalText implements encoding.TextMarshaler.
func (Value) MarshalText() ([]byte, error) { return []byte(Redacted), nil }

// LogValue implements slog.LogValuer.
func (Value) LogValue() slog.Value { return slog.StringValue(Redacted) }

// Wipe overwrites b with zeros (best effort, see Destroy).
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
