// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
)

// cmdPrintCA prints the Root CA exactly as stored (v1 --print-ca).
func (a *App) cmdPrintCA(*opts) int {
	in := a.detect()
	_, raw, err := a.loadRoot(in)
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	// Re-encode from the parsed certificate so only the public certificate
	// is ever printed, even if the file were tampered to contain more.
	c, _ := formats.ParseCertificate(raw)
	_, _ = a.Stdout.Write(formats.EncodeCertificatesPEM(c))
	return ExitOK
}

// cmdExportCA writes only the public Root CA certificate.
func (a *App) cmdExportCA(o *opts) int {
	c, _, err := a.loadRoot(a.detect())
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	data := formats.EncodeCertificatesPEM(c)
	if o.has("--der") {
		data = c.Raw
	}
	out := o.value("--out")
	if out == "" {
		if o.has("--der") {
			a.ui.Error("--der needs --out <file> (binary output is not written to a terminal)")
			return ExitUsage
		}
		_, _ = a.Stdout.Write(data)
		return ExitOK
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	spec := keystore.Public()
	spec.WindowsInherit = true // a user-chosen location keeps its normal ACL
	spec.AllowGroupWritableParent = true
	spec.UID, spec.GID = -1, -1
	if err := keystore.WriteFileAtomic(abs, data, spec); err != nil {
		a.ui.Error("write %s: %v", abs, err)
		return ExitError
	}
	a.ui.OK("Exported public Root CA certificate to %s", abs)
	a.ui.Info("SHA-256 fingerprint: %s", pki.FingerprintColon(c))
	return ExitOK
}

// cmdFingerprint prints the SHA-256 over the Root CA's DER encoding, the
// value operating systems display. (v1's install screen showed a hash of the
// PEM file instead; see docs/audit/v1-baseline.md section 12.)
func (a *App) cmdFingerprint(*opts) int {
	c, _, err := a.loadRoot(a.detect())
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	if a.ui.json {
		_ = a.ui.JSON(map[string]string{
			"subject": c.Subject.String(), "sha256": pki.FingerprintColon(c), "sha256_hex": pki.FingerprintHex(c),
		})
		return ExitOK
	}
	a.ui.Println(pki.FingerprintColon(c))
	return ExitOK
}

// cmdPrintPFXPass prints a PFX password (v1 --print-pfx-pass, root only).
func (a *App) cmdPrintPFXPass(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	in := a.detect()
	var path string
	switch {
	case in.kind == installNone:
		a.ui.Error("%v", errNotInstalled)
		return ExitError
	case in.kind == installV1 || (in.cfg != nil && in.cfg.Profile == config.ProfileLegacyV1 && o.value("--target") == ""):
		path = a.Paths.Legacy(platform.LegacyPFXPass)
	case in.err != nil:
		a.ui.Error("%v", in.err)
		return ExitError
	default:
		id := o.value("--target")
		if id == "" {
			var pfx []string
			for _, c := range in.cfg.Certificates {
				for _, out := range c.Outputs {
					if out.Format == config.FormatPFX {
						pfx = append(pfx, c.ID)
						break
					}
				}
			}
			if len(pfx) != 1 {
				a.ui.Error("choose a certificate with --target <id> (PFX certificates: %s)", strings.Join(pfx, ", "))
				return ExitUsage
			}
			id = pfx[0]
		}
		path = a.Paths.SecretFile(id)
		if c := in.cfg.Find(id); c != nil && c.Kind == config.KindLegacyV1 {
			// The v1 file set keeps v1's password file (also after a move
			// to the new hierarchy).
			path = a.Paths.Legacy(platform.LegacyPFXPass)
		}
	}
	b, err := keystore.ReadFileSafe(path, 4096)
	if err != nil || len(b) == 0 {
		if err == nil || errors.Is(err, os.ErrNotExist) {
			a.ui.Error("PFX password file missing/empty: %s", path)
		} else {
			a.ui.Error("%v", err)
		}
		return ExitError
	}
	// v1 printed the password without a trailing newline (cat of a file
	// written with printf '%s').
	_, _ = a.Stdout.Write(b)
	return ExitOK
}
