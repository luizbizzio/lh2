// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package state stores what Local HTTPS has done: issued certificates,
// deployment results, renewal failures and an event history. It holds no
// secrets (it is readable by `--status` without root, like v1's state.env).
package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/luizbizzio/local-https/internal/keystore"
)

// SchemaVersion is the current state schema.
const SchemaVersion = 1

// MaxStateSize bounds state reads.
const MaxStateSize = 4 << 20

// MaxEvents bounds the retained event history.
const MaxEvents = 300

// State is the persisted runtime state.
type State struct {
	Schema       int                   `json:"schema"`
	InstalledAt  time.Time             `json:"installed_at"`
	LastRunAt    time.Time             `json:"last_run_at"`
	Root         *CAState              `json:"root,omitempty"`
	Intermediate *CAState              `json:"intermediate,omitempty"`
	Certificates map[string]*CertState `json:"certificates"`
	Events       []Event               `json:"events,omitempty"`
	// LedgerHead is the newest compromise-ledger entry this state has seen
	// (ADR 0011); a ledger that no longer contains it was truncated.
	LedgerHead *LedgerHead `json:"ledger_head,omitempty"`
	// Journal records in-flight deployments per certificate so an
	// interrupted run can finish or roll back (renewal.Engine).
	Journal map[string]*Txn `json:"journal,omitempty"`
	// Failures drives bounded exponential backoff per certificate.
	Failures map[string]*Failure `json:"failures,omitempty"`
	// RootBackup is the last verified Root CA key backup; LastBackup the
	// last verified full backup. Both are shown by --status and --doctor.
	RootBackup *BackupRecord `json:"root_backup,omitempty"`
	LastBackup *BackupRecord `json:"last_backup,omitempty"`
	// RootOfflineAt is when the root key was removed by --offline-root.
	RootOfflineAt time.Time `json:"root_offline_at,omitzero"`
	// HierarchyMove tracks a migrated v1 installation moving to the new
	// hierarchy (--new-hierarchy, ADR 0013).
	HierarchyMove *HierarchyMove `json:"hierarchy_move,omitempty"`
}

// HierarchyMove records the steps of moving from the v1 root to a new
// root and intermediate.
type HierarchyMove struct {
	PreparedAt    time.Time `json:"prepared_at"`
	NewRootSHA256 string    `json:"new_root_sha256"`
	OldRootSHA256 string    `json:"old_root_sha256,omitempty"`
	ActivatedAt   time.Time `json:"activated_at,omitzero"`
}

// BackupRecord describes a backup file this host wrote and verified.
type BackupRecord struct {
	At              time.Time `json:"at"`
	Path            string    `json:"path"`
	SHA256          string    `json:"sha256"`
	RootFingerprint string    `json:"root_fingerprint_sha256"`
	IncludesRootKey bool      `json:"includes_root_key"`
}

// Failure records consecutive failed attempts for one certificate.
type Failure struct {
	Count         int       `json:"count"`
	LastError     string    `json:"last_error"`
	LastAt        time.Time `json:"last_at"`
	NextAttemptAt time.Time `json:"next_attempt_at"`
}

// LedgerHead mirrors ledger.Head without importing that package.
type LedgerHead struct {
	Count int    `json:"count"`
	Hash  string `json:"hash"`
}

// Transaction phases.
const (
	// PhaseStaged: a candidate certificate exists; nothing was deployed.
	PhaseStaged = "staged"
	// PhaseInstalling: snapshots are complete and files are being replaced.
	PhaseInstalling = "installing"
	// PhaseApplying: files are in place; services are being reloaded.
	PhaseApplying = "applying"
)

// Txn is one in-flight deployment.
type Txn struct {
	Phase       string                       `json:"phase"`
	StartedAt   time.Time                    `json:"started_at"`
	Candidate   *CertState                   `json:"candidate"`
	SnapshotDir string                       `json:"snapshot_dir,omitempty"`
	Files       []SnapshotFile               `json:"files,omitempty"`
	Services    map[string]map[string]string `json:"services,omitempty"`
	Reason      string                       `json:"reason,omitempty"`
	DeferredAt  time.Time                    `json:"deferred_at,omitzero"`
}

// SnapshotFile records one output file saved before replacement.
type SnapshotFile struct {
	Path    string `json:"path"`
	Existed bool   `json:"existed"`
	Copy    string `json:"copy,omitempty"`
	Mode    uint32 `json:"mode,omitempty"`
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
}

// CAState records the identity of a CA certificate.
type CAState struct {
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	Serial            string    `json:"serial"`
	Subject           string    `json:"subject"`
	NotAfter          time.Time `json:"not_after"`
}

// CertState records the current certificate of one managed entry.
type CertState struct {
	Serial        string        `json:"serial"`
	IssuerSerial  string        `json:"issuer_serial"`
	NotBefore     time.Time     `json:"not_before"`
	NotAfter      time.Time     `json:"not_after"`
	DNSNames      []string      `json:"dns_names,omitempty"`
	IPs           []string      `json:"ips,omitempty"`
	CertSHA256    string        `json:"cert_sha256"`
	KeySPKISHA256 string        `json:"key_spki_sha256"`
	IssuedAt      time.Time     `json:"issued_at"`
	LastDeploy    *DeployResult `json:"last_deploy,omitempty"`
}

// DeployResult records the outcome of the last deployment.
type DeployResult struct {
	At               time.Time `json:"at"`
	OK               bool      `json:"ok"`
	Message          string    `json:"message,omitempty"`
	ServedCertSHA256 string    `json:"served_cert_sha256,omitempty"`
	HealthChecked    bool      `json:"health_checked"`
	// Interruption describes service downtime caused by the deployment
	// (for example the measured DNS gap while Pi-hole FTL restarted).
	Interruption      string   `json:"interruption,omitempty"`
	RolledBack        bool     `json:"rolled_back,omitempty"`
	OutputFilesSHA256 []string `json:"output_files_sha256,omitempty"`
}

// Event is one entry of the history shown by --status and --doctor.
type Event struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Cert    string    `json:"cert,omitempty"`
	Message string    `json:"message"`
}

// New returns an empty state.
func New(now time.Time) *State {
	return &State{Schema: SchemaVersion, InstalledAt: now.UTC(), Certificates: map[string]*CertState{}}
}

// AddEvent appends an event, keeping at most MaxEvents.
func (s *State) AddEvent(at time.Time, kind, cert, msg string) {
	s.Events = append(s.Events, Event{At: at.UTC(), Kind: kind, Cert: cert, Message: msg})
	if len(s.Events) > MaxEvents {
		s.Events = slices.Clone(s.Events[len(s.Events)-MaxEvents:])
	}
}

// Parse decodes a state document strictly.
func Parse(data []byte) (*State, error) {
	if len(data) > MaxStateSize {
		return nil, fmt.Errorf("state is too large (%d bytes)", len(data))
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s State
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("parse state: unexpected data after the JSON object")
	}
	if s.Schema != SchemaVersion {
		return nil, fmt.Errorf("state schema %d is not supported", s.Schema)
	}
	if s.Certificates == nil {
		s.Certificates = map[string]*CertState{}
	}
	for id, c := range s.Certificates {
		if c == nil {
			return nil, fmt.Errorf("parse state: certificate %q is null", id)
		}
	}
	// Malformed values are reported here, not as a crash or a silently
	// skipped renewal later (R18-04, R81-01).
	if h := s.LedgerHead; h != nil && (h.Count < 0 || (h.Count == 0) != (h.Hash == "")) {
		return nil, fmt.Errorf("parse state: malformed ledger_head (count %d)", h.Count)
	}
	for id, txn := range s.Journal {
		if txn == nil || txn.Candidate == nil {
			return nil, fmt.Errorf("parse state: journal entry %q has no candidate", id)
		}
		switch txn.Phase {
		case PhaseStaged, PhaseInstalling, PhaseApplying:
		default:
			return nil, fmt.Errorf("parse state: journal entry %q has an unknown phase %q", id, txn.Phase)
		}
	}
	return &s, nil
}

// Load reads the state file. A missing file returns (nil, os.ErrNotExist).
func Load(path string) (*State, error) {
	b, err := keystore.ReadFileSafe(path, MaxStateSize)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// LoadOrNew loads the state or returns a new one if the file is missing.
func LoadOrNew(path string, now time.Time) (*State, error) {
	s, err := Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return New(now), nil
	}
	return s, err
}

// Save writes the state atomically.
func (s *State) Save(path string, spec keystore.FileSpec) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return keystore.WriteFileAtomic(path, append(b, '\n'), spec)
}
