// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

// Regression tests for the findings fixed before 2.0.0-beta.1 (the IDs
// refer to docs/security/review-2.0-triage.md).

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/luizbizzio/local-https/internal/updater"
)

// R17-06: the binary kept by an update is removed only by a successful
// renewal, never by --update --check or by a failed or dry-run renewal.
func TestUpdateBackupKeptUntilSuccessfulRenewal(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	exe := filepath.Join(h.root, "local-https")
	bak := exe + ".bak"
	h.upd = func() (*updater.Updater, error) {
		// No keys: Check fails after the point where cleanup used to run.
		return &updater.Updater{Base: "https://127.0.0.1:1", Client: updater.NewClient(), Exe: exe, Current: "2.0.0"}, nil
	}
	if err := os.WriteFile(bak, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept := func(what string) {
		t.Helper()
		if _, err := os.Stat(bak); err != nil {
			t.Fatalf("%s removed the previous binary: %v", what, err)
		}
	}
	h.run("--update", "--check")
	kept("--update --check")
	h.run("--update", "--yes")
	kept("a failed --update")
	if code, _, _ := h.run("--renew"); code == ExitOK {
		t.Fatal("renew without an installation must fail")
	}
	kept("a failed renewal")
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != ExitOK {
		t.Fatal("install")
	}
	if code, _, _ := h.run("--renew", "--dry-run"); code != ExitOK {
		t.Fatal("dry run")
	}
	kept("a dry-run renewal")
	if code, o, e := h.run("--renew"); code != ExitOK {
		t.Fatalf("renew: %s %s", o, e)
	}
	if _, err := os.Stat(bak); !os.IsNotExist(err) {
		t.Fatal("a successful renewal must remove the previous binary")
	}
}
