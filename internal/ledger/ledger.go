// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package ledger records key and certificate material that must never be
// used again (ADR 0011). The ledger is append-only and hash-chained. Every
// path that could bring old material back (rollback, snapshot restore,
// backup restore, re-enabling an offline root) must consult it, and a match
// is refused unconditionally: there is no override flag or confirmation.
package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/keystore"
)

// Version is the ledger file format version.
const Version = 1

// MaxSize bounds ledger reads.
const MaxSize = 8 << 20

// ErrTampered means the ledger exists but cannot be trusted (bad JSON or a
// broken hash chain). Callers must fail closed for anything that could
// reinstate old material.
var ErrTampered = errors.New("compromise ledger is damaged or has been modified")

// ErrCompromised is returned when material is listed in the ledger.
var ErrCompromised = errors.New("refusing to use material recorded as compromised")

// Kind is the type of material recorded.
type Kind string

const (
	KindLeafKey      Kind = "leaf-key"
	KindCertificate  Kind = "certificate"
	KindIntermediate Kind = "intermediate"
	KindRoot         Kind = "root"
)

// Entry is one ledger record. Hash covers every other field.
type Entry struct {
	Seq        int       `json:"seq"`
	At         time.Time `json:"at"`
	Kind       Kind      `json:"kind"`
	SPKISHA256 string    `json:"spki_sha256,omitempty"`
	CertSHA256 string    `json:"cert_sha256,omitempty"`
	Serial     string    `json:"serial,omitempty"`
	Reason     string    `json:"reason"`
	Prev       string    `json:"prev"`
	Hash       string    `json:"hash"`
}

// Ledger is the whole file.
type Ledger struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

func entryHash(e Entry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

// Verify checks the format and the hash chain.
func (l *Ledger) Verify() error {
	if l.Version != Version {
		return fmt.Errorf("%w: unsupported version %d", ErrTampered, l.Version)
	}
	prev := ""
	for i, e := range l.Entries {
		if e.Seq != i+1 || e.Prev != prev || entryHash(e) != e.Hash {
			return fmt.Errorf("%w: entry %d does not match the chain", ErrTampered, i+1)
		}
		switch e.Kind {
		case KindLeafKey, KindCertificate, KindIntermediate, KindRoot:
		default:
			return fmt.Errorf("%w: entry %d has unknown kind %q", ErrTampered, i+1, e.Kind)
		}
		if e.SPKISHA256 == "" && e.CertSHA256 == "" {
			return fmt.Errorf("%w: entry %d identifies nothing", ErrTampered, i+1)
		}
		for _, h := range []string{e.SPKISHA256, e.CertSHA256} {
			if h != "" && !isHex64(h) {
				return fmt.Errorf("%w: entry %d has a malformed hash", ErrTampered, i+1)
			}
		}
		prev = e.Hash
	}
	return nil
}

// New returns an empty ledger.
func New() *Ledger { return &Ledger{Version: Version, Entries: []Entry{}} }

// Parse decodes and verifies a ledger document.
func Parse(data []byte) (*Ledger, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%w: file too large", ErrTampered)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var l Ledger
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTampered, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrTampered)
	}
	if l.Entries == nil {
		l.Entries = []Entry{}
	}
	if err := l.Verify(); err != nil {
		return nil, err
	}
	return &l, nil
}

// Load reads the ledger at path. A missing file is an empty ledger; an
// unreadable or invalid one returns ErrTampered.
func Load(path string) (*Ledger, error) {
	b, err := keystore.ReadFileSafe(path, MaxSize)
	if errors.Is(err, os.ErrNotExist) {
		return New(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTampered, err)
	}
	return Parse(b)
}

// LoadExisting reads a ledger that must exist: an explicitly named file
// that is missing is an error, never an empty ledger (R60-01).
func LoadExisting(path string) (*Ledger, error) {
	b, err := keystore.ReadFileSafe(path, MaxSize)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Save writes the ledger atomically after verifying it.
func (l *Ledger) Save(path string, spec keystore.FileSpec) error {
	if err := l.Verify(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return keystore.WriteFileAtomic(path, append(b, '\n'), spec)
}

// Record identifies material to add.
type Record struct {
	Kind       Kind
	SPKISHA256 string
	CertSHA256 string
	Serial     string
	Reason     string
}

func (r Record) normalized() (Record, error) {
	r.SPKISHA256 = strings.ToLower(strings.TrimSpace(r.SPKISHA256))
	r.CertSHA256 = strings.ToLower(strings.TrimSpace(r.CertSHA256))
	r.Serial = strings.ToLower(strings.TrimSpace(r.Serial))
	if r.SPKISHA256 == "" && r.CertSHA256 == "" {
		return r, errors.New("a ledger record needs a key or certificate hash")
	}
	for _, h := range []string{r.SPKISHA256, r.CertSHA256} {
		if h != "" && !isHex64(h) {
			return r, fmt.Errorf("malformed SHA-256 %q", h)
		}
	}
	if strings.TrimSpace(r.Reason) == "" {
		return r, errors.New("a ledger record needs a reason")
	}
	return r, nil
}

// Append adds a record (no-op if the same material is already listed).
func (l *Ledger) Append(r Record, at time.Time) error {
	if err := l.Verify(); err != nil {
		return err
	}
	r, err := r.normalized()
	if err != nil {
		return err
	}
	if l.contains(r) {
		return nil
	}
	prev := ""
	if n := len(l.Entries); n > 0 {
		prev = l.Entries[n-1].Hash
	}
	e := Entry{Seq: len(l.Entries) + 1, At: at.UTC(), Kind: r.Kind, SPKISHA256: r.SPKISHA256,
		CertSHA256: r.CertSHA256, Serial: r.Serial, Reason: r.Reason, Prev: prev}
	e.Hash = entryHash(e)
	l.Entries = append(l.Entries, e)
	return nil
}

func (l *Ledger) contains(r Record) bool {
	for _, e := range l.Entries {
		if e.Kind == r.Kind && e.SPKISHA256 == r.SPKISHA256 && e.CertSHA256 == r.CertSHA256 {
			return true
		}
	}
	return false
}

// Merge returns the union of a and b with a fresh, valid chain. Both inputs
// must verify; entries are never dropped.
func Merge(a, b *Ledger) (*Ledger, error) {
	if err := a.Verify(); err != nil {
		return nil, err
	}
	if err := b.Verify(); err != nil {
		return nil, err
	}
	out := New()
	for _, src := range []*Ledger{a, b} {
		for _, e := range src.Entries {
			if err := out.Append(Record{Kind: e.Kind, SPKISHA256: e.SPKISHA256, CertSHA256: e.CertSHA256, Serial: e.Serial, Reason: e.Reason}, e.At); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// Check returns ErrCompromised (wrapped with the matching entry) if a key
// SPKI hash or certificate hash is listed. Empty arguments are ignored.
func (l *Ledger) Check(spkiSHA256, certSHA256 string) error {
	spki := strings.ToLower(spkiSHA256)
	cert := strings.ToLower(certSHA256)
	for _, e := range l.Entries {
		if (spki != "" && e.SPKISHA256 == spki) || (cert != "" && e.CertSHA256 == cert) {
			return fmt.Errorf("%w: %s recorded on %s (%s)", ErrCompromised, e.Kind, e.At.Format("2006-01-02"), e.Reason)
		}
	}
	return nil
}

// Head identifies the newest entry. Recording it outside the ledger file
// (an anchor file in the config directory and state.json) lets Load detect
// a ledger that lost its newest entries, for example after restoring only
// the state directory from an older backup. An attacker with root can
// rewrite every copy; that case is outside what software can prevent
// (threat model 3.5).
type Head struct {
	Count int    `json:"count"`
	Hash  string `json:"hash"`
}

// Head returns the current head.
func (l *Ledger) Head() Head {
	if n := len(l.Entries); n > 0 {
		return Head{Count: n, Hash: l.Entries[n-1].Hash}
	}
	return Head{}
}

// CheckHead verifies that the ledger still contains the entry h points to.
func (l *Ledger) CheckHead(h Head) error {
	if err := h.valid(); err != nil {
		return err
	}
	if h.Count == 0 {
		return nil
	}
	if len(l.Entries) < h.Count {
		return fmt.Errorf("%w: it has %d entries but %d were recorded (truncated or replaced by an older copy)", ErrTampered, len(l.Entries), h.Count)
	}
	if l.Entries[h.Count-1].Hash != h.Hash {
		return fmt.Errorf("%w: entry %d differs from the recorded head", ErrTampered, h.Count)
	}
	return nil
}

// Store keeps the ledger and its anchor file together.
type Store struct {
	Path       string
	AnchorPath string
	Spec       keystore.FileSpec
	AnchorSpec keystore.FileSpec
}

// valid rejects a malformed head: a negative count, a count of zero with
// a hash, or a positive count without a SHA-256 hash (R18-04).
func (h Head) valid() error {
	if h.Count < 0 || (h.Count == 0 && h.Hash != "") || (h.Count > 0 && !isHex64(h.Hash)) {
		return fmt.Errorf("%w: malformed ledger head (count %d)", ErrTampered, h.Count)
	}
	return nil
}

// Anchor returns the head recorded in the anchor file (zero if absent).
func (s Store) Anchor() (Head, error) { return s.readAnchor() }

func (s Store) readAnchor() (Head, error) {
	b, err := keystore.ReadFileSafe(s.AnchorPath, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return Head{}, nil
	}
	if err != nil {
		return Head{}, fmt.Errorf("%w: anchor: %v", ErrTampered, err)
	}
	var h Head
	if err := json.Unmarshal(b, &h); err != nil || h.valid() != nil {
		return Head{}, fmt.Errorf("%w: anchor file is malformed", ErrTampered)
	}
	return h, nil
}

// Load reads the ledger and verifies it against the anchor file and the
// head recorded in state (stateHead may be zero). The ledger must contain
// the newest of the recorded heads, and the two heads must agree.
func (s Store) Load(stateHead Head) (*Ledger, error) {
	l, err := Load(s.Path)
	if err != nil {
		return nil, err
	}
	anchor, err := s.readAnchor()
	if err != nil {
		return nil, err
	}
	for _, h := range []Head{anchor, stateHead} {
		if err := l.CheckHead(h); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// SyncAnchor brings the anchor file up to the head of l (which Load has
// already shown to contain the anchor's head). A run that stopped between
// writing the ledger and writing the anchor leaves the anchor behind; until
// it is brought up, a damaged ledger could be repaired with a copy that
// lacks the newest records.
func (s Store) SyncAnchor(l *Ledger) error {
	a, err := s.readAnchor()
	if err != nil {
		return err
	}
	h := l.Head()
	if h.Count <= a.Count {
		return nil
	}
	b, _ := json.Marshal(h)
	return keystore.WriteFileAtomic(s.AnchorPath, append(b, '\n'), s.AnchorSpec)
}

// Save writes the ledger, then the anchor. If the process stops between
// the two writes the anchor is merely behind, which Load accepts.
func (s Store) Save(l *Ledger) (Head, error) {
	if err := l.Save(s.Path, s.Spec); err != nil {
		return Head{}, err
	}
	h := l.Head()
	b, _ := json.Marshal(h)
	if err := keystore.WriteFileAtomic(s.AnchorPath, append(b, '\n'), s.AnchorSpec); err != nil {
		return Head{}, err
	}
	return h, nil
}
