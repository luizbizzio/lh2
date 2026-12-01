// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package platform

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/execx"
)

// unitNameRE limits service names passed to systemctl/service to plain unit
// names, so a value read from a config file or a unit listing can never be
// interpreted as an option.
var unitNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]{0,254}$`)

// ValidUnitName reports whether name is a safe service/unit name.
func ValidUnitName(name string) bool { return unitNameRE.MatchString(name) }

// Services controls system services through systemctl, falling back to the
// SysV `service` command like v1 (local-https.sh:272-309).
type Services struct {
	Runner execx.Runner
}

func (s Services) hasSystemctl() bool {
	_, err := s.Runner.LookPath("systemctl")
	return err == nil
}

// Restart restarts a service and reports a useful error.
func (s Services) Restart(ctx context.Context, name string) error {
	if !ValidUnitName(name) {
		return fmt.Errorf("invalid service name %q", name)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	var res execx.Result
	var err error
	switch {
	case s.hasSystemctl():
		res, err = s.Runner.Run(ctx, "systemctl", "restart", "--", name)
	default:
		if _, lerr := s.Runner.LookPath("service"); lerr != nil {
			return errors.New("neither systemctl nor service is available")
		}
		res, err = s.Runner.Run(ctx, "service", name, "restart")
	}
	if err != nil {
		return fmt.Errorf("restart %s: %w: %s", name, err, strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

// Reload asks a service to re-read its configuration without stopping
// (systemctl reload, or service NAME reload).
func (s Services) Reload(ctx context.Context, name string) error {
	if !ValidUnitName(name) {
		return fmt.Errorf("invalid service name %q", name)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var res execx.Result
	var err error
	switch {
	case s.hasSystemctl():
		res, err = s.Runner.Run(ctx, "systemctl", "reload", "--", name)
	default:
		if _, lerr := s.Runner.LookPath("service"); lerr != nil {
			return errors.New("neither systemctl nor service is available")
		}
		res, err = s.Runner.Run(ctx, "service", name, "reload")
	}
	if err != nil {
		return fmt.Errorf("reload %s: %w: %s", name, err, strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

// Show returns one systemd unit property (systemctl show -p P --value).
func (s Services) Show(ctx context.Context, name, prop string) (string, error) {
	if !ValidUnitName(name) || !regexp.MustCompile(`^[A-Za-z]+$`).MatchString(prop) {
		return "", fmt.Errorf("invalid unit or property")
	}
	if !s.hasSystemctl() {
		return "", errors.New("systemctl is not available")
	}
	res, err := s.Runner.Run(ctx, "systemctl", "show", "-p", prop, "--value", "--", name)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

// IsActive reports whether a service is running.
func (s Services) IsActive(ctx context.Context, name string) bool {
	if !ValidUnitName(name) {
		return false
	}
	if s.hasSystemctl() {
		_, err := s.Runner.Run(ctx, "systemctl", "is-active", "--quiet", "--", name)
		return err == nil
	}
	_, err := s.Runner.Run(ctx, "service", name, "status")
	return err == nil
}

// DaemonReload asks systemd to re-read unit files.
func (s Services) DaemonReload(ctx context.Context) error {
	if !s.hasSystemctl() {
		return nil
	}
	_, err := s.Runner.Run(ctx, "systemctl", "daemon-reload")
	return err
}
