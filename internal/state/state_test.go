// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package state

import (
	"strings"
	"testing"
	"time"
)

// A state.env exactly as v1 writes it (local-https.sh:484-499).
const v1StateEnv = `installed_at='2026-08-13T03:10:00+00:00'
last_run_at='2026-11-29T03:12:41+00:00'
hostname='raspberrypi'
domain='pi.hole'
applied_targets='pihole+technitium'
autorenew_method='systemd'
pihole_detected='1'
technitium_detected='1'
tailscale_detected='yes'
rootca_fingerprint_sha256='AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89'
server_enddate_raw='Jan  8 03:12:41 2027 GMT'
server_enddate_epoch='1799378161'
server_enddate_utc='2027-01-08T03:12:41Z'
cert_renewed='0'
`

func TestParseV1StateEnv(t *testing.T) {
	env, err := ParseLegacyEnv([]byte(v1StateEnv))
	if err != nil {
		t.Fatal(err)
	}
	if len(env.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", env.Warnings)
	}
	checks := map[string]string{
		"domain": "pi.hole", "autorenew_method": "systemd", "applied_targets": "pihole+technitium",
		"server_enddate_raw": "Jan  8 03:12:41 2027 GMT", "tailscale_detected": "yes",
	}
	for k, want := range checks {
		if got := env.Value(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if env.Len() != len(LegacyKeys) {
		t.Errorf("parsed %d keys, want %d", env.Len(), len(LegacyKeys))
	}
}

func TestLegacyQuotingRoundTrip(t *testing.T) {
	for _, v := range []string{"", "pi.hole", "it's", "a'b'c", "''", `\'`, "$(reboot)", "`id`", "a b", ";rm -rf /"} {
		q, err := QuoteLegacy(v)
		if err != nil {
			t.Fatal(err)
		}
		got, err := unquoteLegacy(q)
		if err != nil || got != v {
			t.Errorf("round trip %q -> %s -> %q (%v)", v, q, got, err)
		}
	}
	if _, err := QuoteLegacy("a\nb"); err == nil {
		t.Error("newlines must be refused (v1 reads one line per key)")
	}
}

func TestLegacyEnvRejectsShellConstructs(t *testing.T) {
	in := strings.Join([]string{
		"domain=$(reboot)",
		"hostname=`id`",
		"applied_targets='unterminated",
		"autorenew_method='a'b'",
		"export domain='x'",
		"BAD-KEY='x'",
		"pihole_detected=1",
		"domain='second.wins.not'",
		"domain2=plain.value-1",
		"",
		"# comment",
	}, "\n")
	env, err := ParseLegacyEnv([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := env.Get("domain"); ok {
		t.Error("command substitution must not be accepted as a value")
	}
	if env.Value("pihole_detected") != "1" || env.Value("domain2") != "plain.value-1" {
		t.Error("safe unquoted values should be accepted")
	}
	if len(env.Warnings) != 6 {
		t.Errorf("expected 6 warnings, got %d: %v", len(env.Warnings), env.Warnings)
	}
	first, _ := ParseLegacyEnv([]byte("domain='a.lan'\ndomain='b.lan'\n"))
	if first.Value("domain") != "a.lan" {
		t.Error("first occurrence must win, like v1's grep | head -n1")
	}
	if _, err := ParseLegacyEnv([]byte("domain='x'\x00")); err == nil {
		t.Error("NUL bytes must be rejected")
	}
}

func TestFormatLegacyEnvOrder(t *testing.T) {
	b, err := FormatLegacyEnv(map[string]string{"cert_renewed": "1", "domain": "pi.hole", "hostname": "pi"})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "hostname='pi'\ndomain='pi.hole'\ncert_renewed='1'\n" {
		t.Fatalf("unexpected output:\n%s", b)
	}
}

func FuzzLegacyEnv(f *testing.F) {
	f.Add([]byte(v1StateEnv))
	f.Add([]byte("a='\\''"))
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := ParseLegacyEnv(data)
		if err != nil {
			return
		}
		vals := map[string]string{}
		var keys []string
		for k, v := range env.values {
			if strings.ContainsAny(v, "\n\r") {
				t.Fatalf("parsed value for %s contains a newline", k)
			}
			vals[k] = v
			keys = append(keys, k)
		}
		out, err := FormatLegacyEnv(vals, keys...)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseLegacyEnv(out)
		if err != nil || again.Len() != env.Len() {
			t.Fatalf("round trip lost keys: %v", err)
		}
		for k, v := range vals {
			if again.Value(k) != v {
				t.Fatalf("round trip changed %s: %q -> %q", k, v, again.Value(k))
			}
		}
	})
}

func TestStateJSONStrict(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	s := New(now)
	s.Certificates["pihole"] = &CertState{Serial: "ab", NotAfter: now.Add(time.Hour)}
	for i := 0; i < MaxEvents+10; i++ {
		s.AddEvent(now, "renewed", "pihole", "ok")
	}
	if len(s.Events) != MaxEvents {
		t.Fatalf("events not bounded: %d", len(s.Events))
	}
	if _, err := Parse([]byte(`{"schema":1,"certificates":{},"extra":1}`)); err == nil {
		t.Error("unknown fields must be rejected")
	}
	if _, err := Parse([]byte(`{"schema":9,"certificates":{}}`)); err == nil {
		t.Error("unknown schema must be rejected")
	}
	if _, err := Parse([]byte(`{"schema":1,"certificates":{"x":null}}`)); err == nil {
		t.Error("null certificate entries must be rejected")
	}
}

// R18-04, R81-01: malformed ledger heads and journal entries are parse
// errors.
func TestParseRejectsMalformedHeadsAndJournal(t *testing.T) {
	for _, doc := range []string{
		`{"schema":1,"ledger_head":{"count":-1,"hash":""}}`,
		`{"schema":1,"ledger_head":{"count":0,"hash":"abc"}}`,
		`{"schema":1,"ledger_head":{"count":2,"hash":""}}`,
		`{"schema":1,"journal":{"web":{"phase":"bogus","candidate":{"serial":"01"}}}}`,
		`{"schema":1,"journal":{"web":{"phase":"staged"}}}`,
		`{"schema":1,"journal":{"web":null}}`,
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse(%s) must fail", doc)
		}
	}
	if _, err := Parse([]byte(`{"schema":1,"journal":{"web":{"phase":"staged","candidate":{"serial":"01"}}}}`)); err != nil {
		t.Fatalf("a valid staged entry: %v", err)
	}
}
