// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/state"
)

// cmdRepairLedger replaces a damaged compromise ledger with a copy that is
// proven to contain every record made on this host (R18-03): it must hold
// the heads recorded in the anchor file and in the state, which are kept
// apart from the ledger for exactly this check. An older, divergent or
// unprovable copy is refused; there is no override, because a ledger that
// lost a record could let a compromised key come back.
//
//	local-https --repair-ledger FILE    FILE: a ledger (JSON) or a backup
func (a *App) cmdRepairLedger(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	if len(o.args) != 1 {
		a.ui.Error("usage: local-https --repair-ledger FILE [--passphrase-file FILE]  (FILE: a compromise ledger or a backup)")
		return ExitUsage
	}
	return a.withLock(func() int {
		st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
		if err != nil {
			a.ui.Error("state: %v", err)
			return ExitError
		}
		if _, err := a.loadLedger(st); err == nil {
			a.ui.OK("The compromise ledger is intact; nothing to repair.")
			return ExitOK
		}
		cand, err := a.ledgerCandidate(o)
		if err != nil {
			a.ui.Error("%s: %v. Nothing was changed.", o.args[0], err)
			return ExitError
		}
		store := a.ledgerStore()
		anchor, aerr := store.Anchor()
		if aerr != nil {
			a.ui.Error("The anchor file %s is damaged too (%v): it cannot be proven that %s holds every record made on this host. Nothing was changed.", a.Paths.LedgerAnchor, aerr, o.args[0])
			a.ui.Info("See docs/security/ledger-repair.md for what to do when no copy can be proven complete.")
			return ExitError
		}
		heads := []ledger.Head{anchor}
		if st.LedgerHead != nil {
			heads = append(heads, ledger.Head{Count: st.LedgerHead.Count, Hash: st.LedgerHead.Hash})
		}
		for _, h := range heads {
			if err := cand.CheckHead(h); err != nil {
				a.ui.Error("%s is older than, or differs from, the ledger this host recorded (%v): it would lose compromise records. Nothing was changed.", o.args[0], err)
				a.ui.Info("Use a newer copy (a newer backup), or see docs/security/ledger-repair.md.")
				return ExitError
			}
		}
		// The damaged file is kept for investigation, never deleted.
		if _, err := os.Lstat(a.Paths.LedgerFile); err == nil {
			kept := a.Paths.LedgerFile + ".damaged-" + a.Now().UTC().Format("20060102T150405Z")
			if err := os.Rename(a.Paths.LedgerFile, kept); err != nil {
				a.ui.Error("keep the damaged ledger: %v. Nothing was changed.", err)
				return ExitError
			}
			a.ui.Info("The damaged ledger is kept as %s.", kept)
		}
		h, err := store.Save(cand)
		if err != nil {
			a.ui.Error("save the ledger: %v", err)
			return ExitError
		}
		st.LedgerHead = &state.LedgerHead{Count: h.Count, Hash: h.Hash}
		st.AddEvent(a.Now(), "ledger-repaired", "", fmt.Sprintf("%d record(s) from %s", h.Count, o.args[0]))
		if err := st.Save(a.Paths.StateFile, a.PublicSpec); err != nil {
			a.ui.Warn("save state: %v", err)
		}
		a.ui.OK("Compromise ledger repaired: %d record(s), consistent with this host's anchors.", h.Count)
		return ExitOK
	})
}

// ledgerCandidate reads FILE as a ledger, or as a backup holding one.
func (a *App) ledgerCandidate(o *opts) (*ledger.Ledger, error) {
	b, err := keystore.ReadFileSafe(o.args[0], ledger.MaxSize+(64<<20))
	if err != nil {
		return nil, err
	}
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '{' {
		return ledger.Parse(b)
	}
	pass, err := a.existingPassphrase(o)
	if err != nil {
		return nil, err
	}
	ar, _, err := readArchive(o.args[0], pass)
	pass.Destroy()
	if err != nil {
		return nil, err
	}
	defer ar.Wipe()
	lb, ok := ar.Files["compromise-ledger.json"]
	if !ok {
		return nil, errors.New("the backup holds no compromise ledger")
	}
	return ledger.Parse(lb)
}
