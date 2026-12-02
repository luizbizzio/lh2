// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package ledger

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/keystore"
)

var at = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func h(c byte) string { return strings.Repeat(string(c), 64) }

func spec() keystore.FileSpec {
	return keystore.FileSpec{Mode: 0o600, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
}

func TestAppendCheckAndPersist(t *testing.T) {
	l := New()
	if err := l.Append(Record{Kind: KindLeafKey, SPKISHA256: h('a'), Reason: "key copied off host"}, at); err != nil {
		t.Fatal(err)
	}
	if err := l.Append(Record{Kind: KindRoot, CertSHA256: strings.ToUpper(h('b')), Reason: "root replaced"}, at); err != nil {
		t.Fatal(err)
	}
	if err := l.Append(Record{Kind: KindLeafKey, SPKISHA256: h('a'), Reason: "duplicate"}, at); err != nil || len(l.Entries) != 2 {
		t.Fatal("duplicate records must be ignored")
	}
	if err := l.Check(h('a'), ""); !errors.Is(err, ErrCompromised) {
		t.Fatalf("listed key must be refused: %v", err)
	}
	if err := l.Check("", h('b')); !errors.Is(err, ErrCompromised) {
		t.Fatal("listed root must be refused (hashes are case-insensitive)")
	}
	if err := l.Check(h('c'), h('d')); err != nil {
		t.Fatalf("unlisted material: %v", err)
	}
	p := filepath.Join(t.TempDir(), "ledger.json")
	if err := l.Save(p, spec()); err != nil {
		t.Fatal(err)
	}
	back, err := Load(p)
	if err != nil || len(back.Entries) != 2 {
		t.Fatalf("reload: %v", err)
	}
	if empty, err := Load(filepath.Join(t.TempDir(), "missing.json")); err != nil || len(empty.Entries) != 0 {
		t.Fatal("a missing ledger is an empty ledger")
	}
}

func TestTamperingFailsClosed(t *testing.T) {
	l := New()
	_ = l.Append(Record{Kind: KindLeafKey, SPKISHA256: h('a'), Reason: "r1"}, at)
	_ = l.Append(Record{Kind: KindCertificate, CertSHA256: h('b'), Reason: "r2"}, at)
	good, _ := json.Marshal(l)

	mutations := map[string]func(*Ledger){
		"edited hash":   func(x *Ledger) { x.Entries[0].SPKISHA256 = h('f') },
		"removed entry": func(x *Ledger) { x.Entries = x.Entries[1:] },
		"reordered":     func(x *Ledger) { x.Entries[0], x.Entries[1] = x.Entries[1], x.Entries[0] },
		"edited reason": func(x *Ledger) { x.Entries[1].Reason = "nothing happened" },
		"wrong version": func(x *Ledger) { x.Version = 9 },
		"bad kind":      func(x *Ledger) { x.Entries[1].Kind = "other" },
	}
	for name, m := range mutations {
		var x Ledger
		_ = json.Unmarshal(good, &x)
		m(&x)
		b, _ := json.Marshal(&x)
		if _, err := Parse(b); !errors.Is(err, ErrTampered) {
			t.Errorf("%s: expected ErrTampered, got %v", name, err)
		}
	}
	for _, bad := range []string{"", "{", `{"version":1,"entries":[]} trailing`, `{"version":1,"entries":[],"x":1}`} {
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrTampered) {
			t.Errorf("%q: expected ErrTampered", bad)
		}
	}
	p := filepath.Join(t.TempDir(), "ledger.json")
	if err := os.WriteFile(p, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); !errors.Is(err, ErrTampered) {
		t.Fatal("an unreadable ledger must fail closed")
	}
}

func TestMergeIsUnion(t *testing.T) {
	host := New()
	_ = host.Append(Record{Kind: KindLeafKey, SPKISHA256: h('a'), Reason: "host"}, at)
	backup := New()
	_ = backup.Append(Record{Kind: KindLeafKey, SPKISHA256: h('a'), Reason: "same key"}, at)
	_ = backup.Append(Record{Kind: KindIntermediate, CertSHA256: h('e'), Reason: "backup only"}, at)
	m, err := Merge(host, backup)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Entries) != 2 || m.Verify() != nil {
		t.Fatalf("merge must be the de-duplicated union with a valid chain: %d entries", len(m.Entries))
	}
	if m.Check("", h('e')) == nil || m.Check(h('a'), "") == nil {
		t.Fatal("merged ledger must refuse material from both sides")
	}
	broken := New()
	_ = broken.Append(Record{Kind: KindLeafKey, SPKISHA256: h('c'), Reason: "x"}, at)
	broken.Entries[0].Reason = "changed"
	if _, err := Merge(host, broken); !errors.Is(err, ErrTampered) {
		t.Fatal("merging a tampered ledger must fail closed")
	}
}

func TestRecordValidation(t *testing.T) {
	l := New()
	for _, r := range []Record{
		{Kind: KindLeafKey, Reason: "no hash"},
		{Kind: KindLeafKey, SPKISHA256: "abc", Reason: "short"},
		{Kind: KindLeafKey, SPKISHA256: h('a')},
	} {
		if err := l.Append(r, at); err == nil {
			t.Errorf("invalid record accepted: %+v", r)
		}
	}
}

func TestTruncationDetected(t *testing.T) {
	dir := t.TempDir()
	s := Store{Path: filepath.Join(dir, "state", "ledger.json"), AnchorPath: filepath.Join(dir, "config", "ledger.head"), Spec: spec(), AnchorSpec: spec()}
	for _, d := range []string{filepath.Dir(s.Path), filepath.Dir(s.AnchorPath)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	l := New()
	_ = l.Append(Record{Kind: KindLeafKey, SPKISHA256: h('a'), Reason: "first"}, at)
	if _, err := s.Save(l); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(s.Path) // an "older backup" of the ledger with one entry
	_ = l.Append(Record{Kind: KindRoot, CertSHA256: h('b'), Reason: "root compromised"}, at)
	head, err := s.Save(l)
	if err != nil || head.Count != 2 {
		t.Fatalf("save: %v %+v", err, head)
	}
	if _, err := s.Load(head); err != nil {
		t.Fatalf("intact ledger: %v", err)
	}

	// Restoring only the state directory from an older backup drops the
	// newest entry. The chain is still valid, but the anchor catches it.
	if err := os.WriteFile(s.Path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(s.Path); err != nil {
		t.Fatalf("the shortened ledger is a valid chain on its own: %v", err)
	}
	if _, err := s.Load(Head{}); !errors.Is(err, ErrTampered) {
		t.Fatalf("truncation must be detected through the anchor, got %v", err)
	}
	// Even without the anchor file, the head recorded in state catches it.
	if err := os.Remove(s.AnchorPath); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(head); !errors.Is(err, ErrTampered) {
		t.Fatalf("truncation must be detected through the state head, got %v", err)
	}
	// Deleting the ledger entirely is also caught.
	if err := os.Remove(s.Path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(head); !errors.Is(err, ErrTampered) {
		t.Fatalf("a missing ledger with a recorded head must fail closed, got %v", err)
	}
	// A rewritten entry with a consistent new chain differs from the head.
	l2 := New()
	_ = l2.Append(Record{Kind: KindLeafKey, SPKISHA256: h('a'), Reason: "first"}, at)
	_ = l2.Append(Record{Kind: KindRoot, CertSHA256: h('c'), Reason: "different"}, at)
	if err := l2.CheckHead(head); !errors.Is(err, ErrTampered) {
		t.Fatal("a rewritten newest entry must not match the recorded head")
	}
}

// R18-04, Review 132: malformed heads are errors, never a panic or an
// empty anchor; R60-01: an explicitly named ledger file must exist.
func TestMalformedHeadsAndMissingFile(t *testing.T) {
	l := New()
	if err := l.Append(Record{Kind: KindLeafKey, SPKISHA256: h('a'), Reason: "test"}, at); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Head{{Count: -1, Hash: h('c')}, {Count: -5}, {Count: 0, Hash: h('c')}, {Count: 1}, {Count: 1, Hash: "xyz"}} {
		if err := l.CheckHead(bad); !errors.Is(err, ErrTampered) {
			t.Errorf("CheckHead(%+v) = %v, want ErrTampered", bad, err)
		}
	}
	if err := l.CheckHead(Head{}); err != nil {
		t.Fatal("the empty head is valid")
	}
	if err := l.CheckHead(l.Head()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s := Store{Path: filepath.Join(dir, "l.json"), AnchorPath: filepath.Join(dir, "a.json"), Spec: spec(), AnchorSpec: spec()}
	if err := os.WriteFile(s.AnchorPath, []byte(`{"count":0,"hash":"`+h('d')+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Anchor(); !errors.Is(err, ErrTampered) {
		t.Fatalf("a zero-count anchor with a hash must be refused: %v", err)
	}
	if _, err := LoadExisting(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("a missing explicit ledger must be an error")
	}
	if l2, err := Load(filepath.Join(dir, "missing.json")); err != nil || len(l2.Entries) != 0 {
		t.Fatal("the host's own missing ledger is still an empty one")
	}
}
