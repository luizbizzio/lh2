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
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/luizbizzio/local-https/internal/execx"
)

// Local DNS records live in Pi-hole 6's dns.hosts ("IP name [name...]").
// Verified in FTL (src/config/cli.c, toml_helper.c, validator.c): reading
// with "pihole-FTL --config dns.hosts" prints "[ a, b ]" with unquoted
// entries ("[]" when empty); setting takes a JSON array of strings, is
// validated by FTL, and does not restart FTL.

// ErrHostConflict means the name already points at other addresses.
var ErrHostConflict = errors.New("the name already has a different local DNS record in Pi-hole")

// ParseHosts reads FTL's CLI rendering of dns.hosts. The entries are not
// quoted, so an entry that cannot be split unambiguously (one that does not
// start with an IP address and a name, for example because a comment holds
// ", ") makes the whole value unreadable: nothing is guessed.
func ParseHosts(v string) ([]string, error) {
	v = strings.TrimSpace(v)
	if v == "[]" {
		return nil, nil
	}
	if !strings.HasPrefix(v, "[ ") || !strings.HasSuffix(v, " ]") {
		return nil, fmt.Errorf("unexpected dns.hosts value from pihole-FTL: %.80q", v)
	}
	entries := strings.Split(v[2:len(v)-2], ", ")
	for _, e := range entries {
		f := strings.Fields(e)
		if len(f) < 2 || strings.HasPrefix(f[1], "#") {
			return nil, fmt.Errorf("cannot read Pi-hole's local DNS records safely (entry %.60q)", e)
		}
		if _, err := netip.ParseAddr(f[0]); err != nil {
			return nil, fmt.Errorf("cannot read Pi-hole's local DNS records safely (entry %.60q)", e)
		}
	}
	return entries, nil
}

func hostNames(entry string) (netip.Addr, []string) {
	f := strings.Fields(entry)
	ip, _ := netip.ParseAddr(f[0])
	var names []string
	for _, h := range f[1:] {
		if strings.HasPrefix(h, "#") {
			break
		}
		names = append(names, strings.ToLower(strings.TrimSuffix(h, ".")))
	}
	return ip.Unmap(), names
}

// HostRecords returns the addresses name has in entries.
func HostRecords(entries []string, name string) []netip.Addr {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	var out []netip.Addr
	for _, e := range entries {
		ip, names := hostNames(e)
		if slices.Contains(names, name) {
			out = append(out, ip)
		}
	}
	return out
}

// ReadHosts returns Pi-hole's local DNS records.
func ReadHosts(ctx context.Context, r execx.Runner) ([]string, error) {
	v, err := ftlConfig(ctx, r, "dns.hosts")
	if err != nil {
		return nil, err
	}
	return ParseHosts(v)
}

// AddHost adds "ip name" to Pi-hole's local DNS records and keeps every
// other record. It returns false when the record already exists, and
// ErrHostConflict when name points at another address (that record is the
// user's; it is never replaced).
func AddHost(ctx context.Context, r execx.Runner, ip netip.Addr, name string) (bool, error) {
	entries, err := ReadHosts(ctx, r)
	if err != nil {
		return false, err
	}
	ip = ip.Unmap()
	if have := HostRecords(entries, name); len(have) > 0 {
		if slices.Contains(have, ip) {
			return false, nil
		}
		var s []string
		for _, h := range have {
			s = append(s, h.String())
		}
		return false, fmt.Errorf("%w: %s -> %s", ErrHostConflict, name, strings.Join(s, ", "))
	}
	next := append(slices.Clone(entries), ip.String()+" "+name)
	b, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	if err := ftlSet(ctx, r, "dns.hosts", string(b)); err != nil {
		return false, err
	}
	after, err := ReadHosts(ctx, r)
	if err != nil {
		return true, fmt.Errorf("record added, but reading it back failed: %w", err)
	}
	for _, e := range entries {
		if !slices.Contains(after, e) {
			return true, fmt.Errorf("Pi-hole's records changed while adding (missing %.60q); check Local DNS Records in its web interface", e)
		}
	}
	if !slices.Contains(HostRecords(after, name), ip) {
		return true, errors.New("Pi-hole did not keep the new record")
	}
	return true, nil
}
