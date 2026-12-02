// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package scheduler

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
)

// Installer sets up, detects and removes the renewal schedule.
type Installer interface {
	Install(ctx context.Context) (string, error)
	Remove(ctx context.Context) error
	Detect(ctx context.Context) string
}

// ForHost returns the scheduler of an operating system: a systemd timer or
// cron on Linux, cron.d on FreeBSD, a launchd daemon on macOS and a Task
// Scheduler task on Windows. All run "--renew" twice a day with jitter.
func ForHost(goos string, r execx.Runner, svcs platform.Services, unitDir, binary string) Installer {
	switch goos {
	case "darwin":
		return Darwin{Runner: r, Dir: "/Library/LaunchDaemons", Binary: binary}
	case "windows":
		return Windows{Runner: r, Binary: binary}
	case "freebsd":
		return Linux{Runner: r, Services: svcs, CronDir: "/usr/local/etc/cron.d", Binary: binary,
			SystemdRunning: func() bool { return false }}
	}
	return Linux{Runner: r, Services: svcs, UnitDir: unitDir, CronDir: "/etc/cron.d", Binary: binary}
}

// --- macOS (launchd) ---

// LaunchdLabel is the daemon's label (and plist name).
const LaunchdLabel = "com.luizbizzio.local-https.renew"

// Darwin installs a launchd daemon.
type Darwin struct {
	Runner execx.Runner
	Dir    string // /Library/LaunchDaemons
	Binary string
}

func (d Darwin) plist() string { return filepath.Join(d.Dir, LaunchdLabel+".plist") }

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// PlistContent runs --renew at 03:15 and 15:15 local time (launchd runs a
// missed calendar job after wake), with up to an hour of jitter.
func PlistContent(binary string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- ` + marker + ` -->
<plist version="1.0">
<dict>
  <key>Label</key><string>` + LaunchdLabel + `</string>
  <key>ProgramArguments</key>
  <array><string>` + xmlEscape(binary) + `</string><string>--renew</string><string>--jitter</string><string>3600</string></array>
  <key>StartCalendarInterval</key>
  <array>
    <dict><key>Hour</key><integer>3</integer><key>Minute</key><integer>15</integer></dict>
    <dict><key>Hour</key><integer>15</integer><key>Minute</key><integer>15</integer></dict>
  </array>
  <key>StandardOutPath</key><string>/Library/Logs/local-https.log</string>
  <key>StandardErrorPath</key><string>/Library/Logs/local-https.log</string>
</dict>
</plist>
`
}

func (d Darwin) Install(ctx context.Context) (string, error) {
	changed, err := writeIfChanged(d.plist(), PlistContent(d.Binary), 0o644)
	if err != nil {
		return "", err
	}
	loaded := d.Detect(ctx) == "launchd"
	if changed || !loaded {
		_, _ = d.Runner.Run(ctx, "launchctl", "bootout", "system/"+LaunchdLabel)
		if _, err := d.Runner.Run(ctx, "launchctl", "bootstrap", "system", d.plist()); err != nil {
			return "", fmt.Errorf("launchctl bootstrap: %w", err)
		}
	}
	if d.Detect(ctx) != "launchd" {
		return "", errors.New("the launchd daemon is not loaded after installing it")
	}
	return "launchd", nil
}

func (d Darwin) Detect(ctx context.Context) string {
	if _, err := os.Stat(d.plist()); err != nil {
		return ""
	}
	if _, err := d.Runner.Run(ctx, "launchctl", "print", "system/"+LaunchdLabel); err != nil {
		return ""
	}
	return "launchd"
}

func (d Darwin) Remove(ctx context.Context) error {
	_, _ = d.Runner.Run(ctx, "launchctl", "bootout", "system/"+LaunchdLabel)
	if b, err := keystore.ReadFileSafe(d.plist(), 1<<16); err == nil && strings.Contains(string(b), marker) {
		return keystore.RemoveFile(d.plist())
	}
	return nil
}

// --- Windows (Task Scheduler) ---

// TaskName is the scheduled task (in its own "Local HTTPS" folder).
const TaskName = `\Local HTTPS\Renew`

// Windows installs a Task Scheduler task running as SYSTEM.
type Windows struct {
	Runner execx.Runner
	Binary string
	// TempDir holds the task XML while schtasks reads it (default: "task"
	// in the state directory). It is given a protected DACL (SYSTEM and
	// Administrators only) first: the XML defines a task that runs as
	// SYSTEM, so no unelevated process, not even one of the administrator
	// who runs the installation, may replace it before schtasks reads it
	// (R19-04). The user's %TEMP% does not give that protection.
	TempDir string
	// DirSpec and FileSpec protect TempDir and the XML (default: private,
	// SYSTEM and Administrators only on Windows; tests add their own user).
	DirSpec  *keystore.DirSpec
	FileSpec *keystore.FileSpec
}

// TaskXML runs --renew at 03:15 and 15:15 with a random delay of up to an
// hour, as SYSTEM, starting a missed run when the computer is back.
func TaskXML(binary string) string {
	trigger := func(at string) string {
		return `    <CalendarTrigger>
      <StartBoundary>2026-01-01T` + at + `</StartBoundary>
      <RandomDelay>PT1H</RandomDelay>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
`
	}
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Local HTTPS certificate renewal. ` + marker + `</Description>
  </RegistrationInfo>
  <Triggers>
` + trigger("03:15:00") + trigger("15:15:00") + `  </Triggers>
  <Principals>
    <Principal id="LocalSystem">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="LocalSystem">
    <Exec>
      <Command>` + xmlEscape(binary) + `</Command>
      <Arguments>--renew</Arguments>
    </Exec>
  </Actions>
</Task>
`
}

// utf16File encodes s as UTF-16LE with a byte order mark (what schtasks
// expects for an XML declared as UTF-16).
func utf16File(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2+2*len(u))
	b[0], b[1] = 0xFF, 0xFE
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[2+2*i:], v)
	}
	return b
}

// stagingDir is where the task XML is written: TempDir if set, otherwise a
// private directory in the state directory, never the user's %TEMP%.
func (w Windows) stagingDir() string {
	if w.TempDir != "" {
		return w.TempDir
	}
	return filepath.Join(platform.Default().StateDir, "task")
}

func (w Windows) Install(ctx context.Context) (string, error) {
	dir := w.stagingDir()
	ds, fs := keystore.PrivateDir(), keystore.Private()
	if w.DirSpec != nil {
		ds = *w.DirSpec
	}
	if w.FileSpec != nil {
		fs = *w.FileSpec
	}
	if err := keystore.EnsureDir(dir, ds); err != nil {
		return "", err
	}
	xmlPath := filepath.Join(dir, "renew-task.xml")
	if err := keystore.WriteFileAtomic(xmlPath, utf16File(TaskXML(w.Binary)), fs); err != nil {
		return "", err
	}
	defer func() { _ = keystore.RemoveFile(xmlPath) }()
	if res, err := w.Runner.Run(ctx, "schtasks.exe", "/Create", "/TN", TaskName, "/XML", xmlPath, "/F"); err != nil {
		return "", fmt.Errorf("schtasks /Create: %v %s", err, strings.TrimSpace(string(res.Stderr)))
	}
	if w.Detect(ctx) != "task-scheduler" {
		return "", errors.New("the scheduled task is missing after creating it")
	}
	return "task-scheduler", nil
}

func (w Windows) Detect(ctx context.Context) string {
	res, err := w.Runner.Run(ctx, "schtasks.exe", "/Query", "/TN", TaskName, "/XML")
	if err != nil || !strings.Contains(decodeMaybeUTF16(res.Stdout), "Local HTTPS certificate renewal") {
		return ""
	}
	return "task-scheduler"
}

func (w Windows) Remove(ctx context.Context) error {
	if w.Detect(ctx) == "" {
		return nil
	}
	_, err := w.Runner.Run(ctx, "schtasks.exe", "/Delete", "/TN", TaskName, "/F")
	return err
}

func decodeMaybeUTF16(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2+2*i:])
		}
		return string(utf16.Decode(u))
	}
	return string(b)
}
