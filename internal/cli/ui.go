// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
)

// ui prints human output in v1's style ("[✓] Done.") or JSON. Colors are
// used only on terminals and never with NO_COLOR or --no-color.
type ui struct {
	out, err io.Writer
	in       *bufio.Reader
	color    bool
	ascii    bool
	json     bool
	verbose  bool
	// interactive is false for non-TTY stdin or LOCAL_HTTPS_NONINTERACTIVE,
	// matching v1 (local-https.sh:41).
	interactive bool
}

const (
	cReset  = "\033[0m"
	cRed    = "\033[31m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cBlue   = "\033[34m"
	cCyan   = "\033[36m"
	cGray   = "\033[90m"
	cBold   = "\033[1m"
)

func (u *ui) paint(code, s string) string {
	if !u.color {
		return s
	}
	return code + s + cReset
}

func (u *ui) sym(kind string) string {
	if u.ascii || runtime.GOOS == "windows" {
		switch kind {
		case "ok":
			return "[OK]"
		case "fail":
			return "[X]"
		}
	}
	switch kind {
	case "ok":
		return "[✓]"
	case "fail":
		return "[✗]"
	case "warn":
		return "[!]"
	case "step":
		return "[>]"
	}
	return "[i]"
}

func (u *ui) line(w io.Writer, code, kind, msg string) {
	if u.json {
		return
	}
	fmt.Fprintf(w, "%s %s\n", u.paint(code, u.sym(kind)), msg)
}

func (u *ui) OK(format string, a ...any) { u.line(u.out, cGreen, "ok", fmt.Sprintf(format, a...)) }
func (u *ui) Info(format string, a ...any) {
	u.line(u.out, cBlue, "info", fmt.Sprintf(format, a...))
}
func (u *ui) Step(format string, a ...any) { u.line(u.out, cCyan, "step", fmt.Sprintf(format, a...)) }
func (u *ui) Warn(format string, a ...any) {
	u.line(u.out, cYellow, "warn", fmt.Sprintf(format, a...))
}
func (u *ui) Fail(format string, a ...any) { u.line(u.err, cRed, "fail", fmt.Sprintf(format, a...)) }

// Error prints v1's error format ("[ERROR] ...") to stderr.
func (u *ui) Error(format string, a ...any) {
	if u.json {
		return
	}
	fmt.Fprintf(u.err, "%s %s\n", u.paint(cRed, "[ERROR]"), fmt.Sprintf(format, a...))
}

// Verbose prints only with --verbose / LOCAL_HTTPS_VERBOSE.
func (u *ui) Verbose(format string, a ...any) {
	if u.verbose {
		u.Info(format, a...)
	}
}

// Println prints a plain line (suppressed in JSON mode).
func (u *ui) Println(a ...any) {
	if !u.json {
		fmt.Fprintln(u.out, a...)
	}
}

// Printf prints plain formatted text (suppressed in JSON mode).
func (u *ui) Printf(format string, a ...any) {
	if !u.json {
		fmt.Fprintf(u.out, format, a...)
	}
}

// Section prints a heading like v1's status output ("[Install]").
func (u *ui) Section(name string) {
	if !u.json {
		fmt.Fprintf(u.out, "\n%s\n", u.paint(cBold, "["+name+"]"))
	}
}

// KV prints "- key: value".
func (u *ui) KV(k string, v any) {
	if !u.json {
		fmt.Fprintf(u.out, "- %s: %v\n", k, v)
	}
}

// JSON writes v as indented JSON to stdout.
func (u *ui) JSON(v any) error {
	enc := json.NewEncoder(u.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// Ask prompts for a line; empty input returns def. Non-interactive runs
// return def without prompting.
func (u *ui) Ask(question, def string) string {
	if !u.interactive || u.in == nil {
		return def
	}
	fmt.Fprintf(u.out, "%s %s [%s]: ", u.paint(cCyan, "[?]"), question, def)
	line, err := u.in.ReadString('\n')
	if err != nil && line == "" {
		return def
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

// Confirm asks a yes/no question, repeating on invalid input like v1's
// prompt_yn_loop. Non-interactive runs return def.
func (u *ui) Confirm(question string, def bool) bool {
	if !u.interactive || u.in == nil {
		return def
	}
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	for i := 0; i < 5; i++ {
		fmt.Fprintf(u.out, "%s %s (%s): ", u.paint(cCyan, "[?]"), question, hint)
		line, err := u.in.ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		switch {
		case ans == "y" || ans == "yes":
			return true
		case ans == "n" || ans == "no":
			return false
		case err != nil:
			// End of input or a read error is never consent (R105-01).
			return false
		case ans == "":
			return def
		}
		u.Warn("Invalid input. Type y or n.")
	}
	// Five invalid answers cancel; they never select the default.
	return false
}
