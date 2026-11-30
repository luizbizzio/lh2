// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package state

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// v1 wrote /var/lib/local-https/state.env with key='value' lines produced by
// sh_quote (local-https.sh:122-125) and read single keys back with grep
// (local-https.sh:148-156). It was never sourced. This parser accepts exactly
// that format and nothing that would need a shell to interpret.

// MaxLegacyEnvSize bounds state.env reads; v1 files are well under 1 KiB.
const MaxLegacyEnvSize = 64 << 10

// LegacyKeys lists v1's state.env keys in the order v1 wrote them
// (local-https.sh:484-499).
var LegacyKeys = []string{
	"installed_at", "last_run_at", "hostname", "domain", "applied_targets",
	"autorenew_method", "pihole_detected", "technitium_detected", "tailscale_detected",
	"rootca_fingerprint_sha256", "server_enddate_raw", "server_enddate_epoch",
	"server_enddate_utc", "cert_renewed",
}

var (
	legacyKeyRE       = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,63}$`)
	legacyUnquotedRE  = regexp.MustCompile(`^[A-Za-z0-9._:/@+,=-]*$`)
	errLegacyQuote    = errors.New("malformed single-quoted value")
	errLegacyNewlines = errors.New("value contains a newline or NUL")
)

// LegacyEnv is a parsed state.env. Values keep v1's first-occurrence
// semantics (`grep ... | head -n1`).
type LegacyEnv struct {
	values map[string]string
	// Warnings lists lines that were skipped and why.
	Warnings []string
}

// Get returns the value of key and whether it was present.
func (e *LegacyEnv) Get(key string) (string, bool) {
	v, ok := e.values[key]
	return v, ok
}

// Value returns the value of key or "".
func (e *LegacyEnv) Value(key string) string { return e.values[key] }

// Len returns the number of keys.
func (e *LegacyEnv) Len() int { return len(e.values) }

// ParseLegacyEnv parses a v1 state.env strictly. Malformed lines are skipped
// with a warning rather than guessed at; a file that is not text at all is an
// error.
func ParseLegacyEnv(data []byte) (*LegacyEnv, error) {
	if len(data) > MaxLegacyEnvSize {
		return nil, fmt.Errorf("state.env is too large (%d bytes)", len(data))
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("state.env contains NUL bytes")
	}
	env := &LegacyEnv{values: map[string]string{}}
	seen := map[string]bool{}
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			env.Warnings = append(env.Warnings, fmt.Sprintf("line %d: not key=value", i+1))
			continue
		}
		key, rawVal := line[:eq], line[eq+1:]
		if !legacyKeyRE.MatchString(key) {
			env.Warnings = append(env.Warnings, fmt.Sprintf("line %d: invalid key", i+1))
			continue
		}
		// v1 used the first line for a key even if its value was unusable
		// (`grep ... | head -n1`); a later line never replaces it.
		if seen[key] {
			continue
		}
		seen[key] = true
		val, err := unquoteLegacy(rawVal)
		if err != nil {
			env.Warnings = append(env.Warnings, fmt.Sprintf("line %d (%s): %v", i+1, key, err))
			continue
		}
		env.values[key] = val
	}
	return env, nil
}

// unquoteLegacy reverses sh_quote: a single-quoted string in which every
// embedded quote was written as the four characters quote, backslash,
// quote, quote.
// Unquoted values are accepted only from a conservative character set.
func unquoteLegacy(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x20 && c != '\t' || c == 0x7f {
			return "", errors.New("value contains control characters")
		}
	}
	if v[0] != '\'' {
		if !legacyUnquotedRE.MatchString(v) {
			return "", errors.New("unquoted value contains characters that would need a shell")
		}
		return v, nil
	}
	if len(v) < 2 || v[len(v)-1] != '\'' {
		return "", errLegacyQuote
	}
	inner := v[1 : len(v)-1]
	var b strings.Builder
	for i := 0; i < len(inner); {
		if inner[i] != '\'' {
			b.WriteByte(inner[i])
			i++
			continue
		}
		if strings.HasPrefix(inner[i:], `'\''`) {
			b.WriteByte('\'')
			i += 4
			continue
		}
		return "", errLegacyQuote
	}
	return b.String(), nil
}

// QuoteLegacy reproduces v1's sh_quote.
func QuoteLegacy(v string) (string, error) {
	if strings.ContainsAny(v, "\n\r\x00") {
		return "", errLegacyNewlines
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'", nil
}

// FormatLegacyEnv writes values in v1's key order; keys not in LegacyKeys
// follow in the order given by extra.
func FormatLegacyEnv(values map[string]string, extra ...string) ([]byte, error) {
	var b bytes.Buffer
	for _, k := range append(append([]string{}, LegacyKeys...), extra...) {
		v, ok := values[k]
		if !ok {
			continue
		}
		if !legacyKeyRE.MatchString(k) {
			return nil, fmt.Errorf("invalid state key %q", k)
		}
		q, err := QuoteLegacy(v)
		if err != nil {
			return nil, fmt.Errorf("state key %s: %w", k, err)
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(q)
		b.WriteByte('\n')
	}
	return b.Bytes(), nil
}
