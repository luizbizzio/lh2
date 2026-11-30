// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build windows

package keystore

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestProtectedDACL(t *testing.T) {
	d := testDir(t)
	p := filepath.Join(d, "k")
	if err := WriteFileAtomic(p, []byte("x"), testSpec(0o600)); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	ctl, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("DACL must be protected (no inheritance)")
	}
	s := sd.String()
	for _, want := range []string{"(A;;FA;;;SY)", "(A;;FA;;;BA)"} {
		if !strings.Contains(s, want) {
			t.Fatalf("DACL %s lacks %s", s, want)
		}
	}
	if strings.Contains(s, ";WD)") || strings.Contains(s, ";BU)") || strings.Contains(s, ";AU)") {
		t.Fatalf("DACL must not grant Everyone/Users/Authenticated Users: %s", s)
	}
}

func TestSDDLRejectsBadSID(t *testing.T) {
	if _, err := sddlFor([]string{"not-a-sid"}, false, false); err == nil {
		t.Fatal("invalid SID must be rejected")
	}
	s, err := sddlFor([]string{"S-1-5-19"}, false, true)
	if err != nil || !strings.HasPrefix(s, "D:P") || !strings.Contains(s, "(A;OICI;FR;;;S-1-5-19)") {
		t.Fatalf("sddl = %s, %v", s, err)
	}
}
