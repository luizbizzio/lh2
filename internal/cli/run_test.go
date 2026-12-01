// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestRunLoopStopsCleanly(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	var out, errb bytes.Buffer
	app := h.app(&out, &errb)
	app.RunContext = func(ctx context.Context) context.Context {
		c, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		_ = cancel
		return c
	}
	if code := app.Run([]string{"run"}); code != 0 {
		t.Fatalf("run: %d %s %s", code, out.String(), errb.String())
	}
	for _, want := range []string{"Renewal loop started", "No renewal needed", "Next renewal check", "Stopping the renewal loop"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("run output lacks %q:\n%s", want, out.String())
		}
	}
	if code, _, e := h.run("run", "--interval", "5m"); code != ExitUsage || !strings.Contains(e, "between 1h and 24h") {
		t.Fatalf("interval validation: %d %s", code, e)
	}
}

func TestContainerModeDisablesUpdateAndHostSchedule(t *testing.T) {
	h := newHarness(t)
	var out, errb bytes.Buffer
	app := h.app(&out, &errb)
	app.Container = true
	if code := app.Run([]string{"--update", "--yes"}); code != ExitError || !strings.Contains(errb.String(), "pull a newer image") {
		t.Fatalf("update in a container: %d %s", code, errb.String())
	}
	out.Reset()
	app = h.app(&out, &errb)
	app.Container = true
	if code := app.Run([]string{"--install", "--domain", "home.lan", "--yes"}); code != 0 || !strings.Contains(out.String(), "Container mode") {
		t.Fatalf("install in a container: %d\n%s", code, out.String())
	}
}
