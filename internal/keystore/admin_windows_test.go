// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build windows

package keystore

// Production ACL tests: they use the real specs (no current-user ACE), so
// they need an elevated process. They run only on disposable CI runners
// (LOCAL_HTTPS_TEST_ADMIN=1).

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func requireAdmin(t *testing.T) {
	t.Helper()
	if os.Getenv("LOCAL_HTTPS_TEST_ADMIN") != "1" || !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process and LOCAL_HTTPS_TEST_ADMIN=1 (disposable CI only)")
	}
}

// aces returns the SDDL ACE strings of path's DACL.
func aces(t *testing.T, path string) (protected bool, list []string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	ctl, _, _ := sd.Control()
	s := sd.String()
	i := strings.Index(s, "D:")
	if i < 0 {
		t.Fatalf("no DACL in %s", s)
	}
	d := s[i+2:]
	for _, part := range strings.Split(d, "(") {
		if p := strings.TrimSuffix(strings.TrimSpace(part), ")"); p != "" && p != "P" && p != "PAI" && p != "AI" {
			list = append(list, p)
		}
	}
	return ctl&windows.SE_DACL_PROTECTED != 0, list
}

func TestAdminProductionACLs(t *testing.T) {
	requireAdmin(t)
	base := filepath.Join(os.Getenv("ProgramData"), "local-https-acl-test")
	_ = os.RemoveAll(base)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := EnsureDir(base, PrivateDir()); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(base, "root.key")
	if err := WriteFileAtomic(key, []byte("secret"), Private()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{base, key} {
		prot, list := aces(t, p)
		if !prot {
			t.Fatalf("%s: DACL must be protected (no inherited entries)", p)
		}
		if len(list) != 2 {
			t.Fatalf("%s: expected exactly SYSTEM and Administrators, got %v", p, list)
		}
		for _, a := range list {
			if !strings.HasSuffix(a, ";SY") && !strings.HasSuffix(a, ";BA") {
				t.Fatalf("%s: unexpected ACE %q", p, a)
			}
		}
	}
	// Independent check with icacls.
	out, err := exec.Command("icacls", key).CombinedOutput()
	if err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	s := string(out)
	for _, bad := range []string{"Everyone", "BUILTIN\\Users", "Authenticated Users", "CREATOR OWNER"} {
		if strings.Contains(s, bad) {
			t.Fatalf("icacls shows %q:\n%s", bad, s)
		}
	}
	if !strings.Contains(s, "NT AUTHORITY\\SYSTEM") || !strings.Contains(s, "BUILTIN\\Administrators") {
		t.Fatalf("icacls output unexpected:\n%s", s)
	}
	t.Logf("icacls:\n%s", s)
	// An elevated administrator can still read it through the Administrators ACE.
	if b, err := ReadFileSafe(key, 100); err != nil || string(b) != "secret" {
		t.Fatalf("read back: %v", err)
	}
	// A service reader SID gets read access only.
	svc := filepath.Join(base, "server.pfx")
	spec := Private()
	spec.WindowsReadSIDs = []string{"S-1-5-19"} // LOCAL SERVICE
	if err := WriteFileAtomic(svc, []byte("pfx"), spec); err != nil {
		t.Fatal(err)
	}
	_, list := aces(t, svc)
	found := false
	for _, a := range list {
		if strings.HasSuffix(a, ";S-1-5-19") || strings.HasSuffix(a, ";LS") {
			found = true
			if !strings.Contains(a, ";FR;") {
				t.Fatalf("reader ACE must be read-only: %s", a)
			}
		}
	}
	if !found {
		t.Fatalf("reader ACE missing: %v", list)
	}
}
