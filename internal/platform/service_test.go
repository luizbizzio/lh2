// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package platform

import (
	"context"
	"strings"
	"testing"

	"github.com/luizbizzio/local-https/internal/execx"
)

type recRunner struct {
	have  map[string]bool
	calls []string
}

func (r *recRunner) LookPath(n string) (string, error) {
	if r.have[n] {
		return "/usr/bin/" + n, nil
	}
	return "", execx.ErrNotFound
}

func (r *recRunner) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return execx.Result{Stdout: []byte("dns-server\n")}, nil
}

func TestServicesCommands(t *testing.T) {
	r := &recRunner{have: map[string]bool{"systemctl": true}}
	s := Services{Runner: r}
	ctx := context.Background()
	if err := s.Restart(ctx, "pihole-FTL"); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Show(ctx, "dns.service", "User"); err != nil || v != "dns-server" {
		t.Fatalf("Show: %q %v", v, err)
	}
	want := []string{"systemctl restart -- pihole-FTL", "systemctl show -p User --value -- dns.service"}
	for i, w := range want {
		if r.calls[i] != w {
			t.Fatalf("call %d = %q, want %q", i, r.calls[i], w)
		}
	}
	for _, bad := range []string{"--now", "-x", "a b", "a;b", "", "../x"} {
		if err := s.Restart(ctx, bad); err == nil {
			t.Errorf("unsafe unit name %q accepted", bad)
		}
	}
	if _, err := s.Show(ctx, "dns.service", "User;id"); err == nil {
		t.Error("unsafe property accepted")
	}
	sysv := &recRunner{have: map[string]bool{"service": true}}
	if err := (Services{Runner: sysv}).Restart(ctx, "lighttpd"); err != nil || sysv.calls[0] != "service lighttpd restart" {
		t.Fatalf("SysV fallback: %v %v", err, sysv.calls)
	}
}
