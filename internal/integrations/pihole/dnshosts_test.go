// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pihole

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/luizbizzio/local-https/internal/execx"
)

func TestParseHosts(t *testing.T) {
	got, err := ParseHosts("[ 192.168.1.5 nas.lan, fd00::5 nas6.lan  nas6, 10.0.0.2 x.lan # printer ]")
	if err != nil || len(got) != 3 || got[1] != "fd00::5 nas6.lan  nas6" || got[2] != "10.0.0.2 x.lan # printer" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := ParseHosts("[]"); err != nil || got != nil {
		t.Fatalf("empty: %q %v", got, err)
	}
	for _, bad := range []string{
		"[ 10.0.0.2 x.lan # a, b ]", // ", " inside a comment: cannot be split safely
		"[ nas.lan 10.0.0.2 ]",
		"[ 10.0.0.2 ]",
		`["10.0.0.2 x.lan"]`,
		"",
	} {
		if _, err := ParseHosts(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	recs := HostRecords(got, "NAS6")
	if len(recs) != 1 || recs[0] != netip.MustParseAddr("fd00::5") {
		t.Fatalf("records: %v", recs)
	}
	if len(HostRecords(got, "printer")) != 0 {
		t.Fatal("comments are not names")
	}
}

// fakeHosts keeps dns.hosts like pihole-FTL --config does.
type fakeHosts struct {
	hosts []string
	sets  int
}

func (f *fakeHosts) LookPath(name string) (string, error) { return "/usr/bin/" + name, nil }
func (f *fakeHosts) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	if name != "pihole-FTL" || len(args) < 2 || args[0] != "--config" || args[1] != "dns.hosts" {
		return execx.Result{}, errors.New("unexpected command")
	}
	if len(args) == 3 {
		f.sets++
		if err := json.Unmarshal([]byte(args[2]), &f.hosts); err != nil {
			return execx.Result{ExitCode: 2}, err
		}
	}
	if len(f.hosts) == 0 {
		return execx.Result{Stdout: []byte("[]\n")}, nil
	}
	return execx.Result{Stdout: []byte("[ " + strings.Join(f.hosts, ", ") + " ]\n")}, nil
}

func TestAddHost(t *testing.T) {
	ctx := context.Background()
	f := &fakeHosts{hosts: []string{"10.9.8.7 other.lan"}}
	ip := netip.MustParseAddr("192.168.1.10")
	if added, err := AddHost(ctx, f, ip, "nas.home.arpa"); err != nil || !added {
		t.Fatalf("add: %v %v", added, err)
	}
	if strings.Join(f.hosts, "|") != "10.9.8.7 other.lan|192.168.1.10 nas.home.arpa" {
		t.Fatalf("other records must be kept: %q", f.hosts)
	}
	if added, err := AddHost(ctx, f, netip.MustParseAddr("::ffff:192.168.1.10"), "NAS.home.arpa."); err != nil || added || f.sets != 1 {
		t.Fatalf("an existing record is not added again: %v %v (sets %d)", added, err, f.sets)
	}
	if _, err := AddHost(ctx, f, netip.MustParseAddr("192.168.1.11"), "nas.home.arpa"); !errors.Is(err, ErrHostConflict) || f.sets != 1 {
		t.Fatalf("a different address for the name must not replace the user's record: %v", err)
	}
	f.hosts = []string{"10.0.0.2 x.lan # a, b"}
	if _, err := AddHost(ctx, f, ip, "nas.home.arpa"); err == nil || f.sets != 1 {
		t.Fatal("unreadable records must stop the change")
	}
}
