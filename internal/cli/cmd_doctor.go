// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/backup"
	"github.com/luizbizzio/local-https/internal/buildinfo"
	"github.com/luizbizzio/local-https/internal/ca"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/integrations/pihole"
	"github.com/luizbizzio/local-https/internal/integrations/technitium"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/renewal"
	"github.com/luizbizzio/local-https/internal/state"
)

// Finding severities.
const (
	sevOK   = "ok"
	sevInfo = "info"
	sevWarn = "warn"
	sevFail = "fail"
)

type finding struct {
	Check    string `json:"check"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Fix      string `json:"fix,omitempty"`
}

type doctor struct {
	a        *App
	st       *state.State
	findings []finding
	// sensitive values masked by --report (host names, domains, addresses).
	sensitive []string
}

func (d *doctor) add(check, sev, msg, fix string) {
	d.findings = append(d.findings, finding{Check: check, Severity: sev, Message: msg, Fix: fix})
}

func (d *doctor) secretish(vals ...string) {
	for _, v := range vals {
		if v = strings.TrimSpace(v); len(v) >= 3 {
			d.sensitive = append(d.sensitive, v)
		}
	}
}

// legacyPihole is the pre-1.0 pihole-https certificate directory.
const legacyPihole = "/etc/ssl/mycerts"

func (a *App) cmdDoctor(o *opts) int {
	d := &doctor{a: a}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	d.run(ctx)

	fails, warns := 0, 0
	for _, f := range d.findings {
		switch f.Severity {
		case sevFail:
			fails++
		case sevWarn:
			warns++
		}
	}
	if a.ui.json {
		// --report masks names in JSON too (R33-01): a copy is masked, so
		// plain --json still shows the real values.
		findings := d.findings
		if o.has("--report") {
			mask := d.masker(true)
			findings = make([]finding, len(d.findings))
			for i, f := range d.findings {
				findings[i] = finding{Check: mask(f.Check), Severity: f.Severity, Message: mask(f.Message), Fix: mask(f.Fix)}
			}
		}
		_ = a.ui.JSON(map[string]any{"version": buildinfo.Version, "findings": findings, "problems": fails, "warnings": warns, "masked": o.has("--report")})
	} else {
		report := o.has("--report")
		mask := d.masker(report)
		if report {
			fmt.Fprintf(a.Stdout, "Local HTTPS doctor report (%s, %s/%s). Host names and addresses are masked.\n\n", buildinfo.Version, runtime.GOOS, runtime.GOARCH)
		}
		for _, f := range d.findings {
			line := f.Check + ": " + mask(f.Message)
			switch {
			case report:
				fmt.Fprintf(a.Stdout, "[%s] %s\n", f.Severity, line)
			case f.Severity == sevOK:
				a.ui.OK("%s", line)
			case f.Severity == sevInfo:
				a.ui.Info("%s", line)
			case f.Severity == sevWarn:
				a.ui.Warn("%s", line)
			default:
				a.ui.Fail("%s", line)
			}
			if f.Fix != "" {
				fmt.Fprintf(a.Stdout, "      fix: %s\n", mask(f.Fix))
			}
		}
		fmt.Fprintf(a.Stdout, "\n%d problem(s), %d warning(s).\n", fails, warns)
		if !report && fails+warns > 0 {
			fmt.Fprintln(a.Stdout, "To share this with others (masked): local-https --doctor --report")
		}
	}
	if fails > 0 {
		return ExitError
	}
	return ExitOK
}

// masker replaces host names, domains and addresses for --report.
func (d *doctor) masker(on bool) func(string) string {
	if !on {
		return func(s string) string { return s }
	}
	vals := append([]string(nil), d.sensitive...)
	sort.Slice(vals, func(i, j int) bool { return len(vals[i]) > len(vals[j]) })
	pairs := []string{}
	seen := map[string]bool{}
	n := 0
	for _, v := range vals {
		if seen[v] {
			continue
		}
		seen[v] = true
		n++
		pairs = append(pairs, v, fmt.Sprintf("<redacted-%d>", n))
	}
	r := strings.NewReplacer(pairs...)
	return r.Replace
}

func (d *doctor) run(ctx context.Context) {
	a := d.a
	now := a.Now()
	host := a.Hostname()
	d.secretish(host)
	priv := a.Privileged()
	if !priv {
		d.add("Privileges", sevWarn, "not running as root/Administrator: private keys and permissions are not checked", "run: sudo local-https --doctor")
	}

	in := a.detect()
	switch {
	case in.kind == installNone:
		d.add("Installation", sevFail, "Local HTTPS is not installed", "local-https --install")
		return
	case in.kind == installV1:
		d.add("Installation", sevInfo, "a v1 installation that 2.0 has not adopted yet; the next renewal adopts it without changing files", "local-https --renew")
		return
	case in.err != nil:
		d.add("Configuration", sevFail, in.err.Error(), "fix or restore "+a.Paths.ConfigFile)
		return
	}
	cfg := in.cfg
	d.secretish(cfg.Identity.Domain)
	d.secretish(cfg.Identity.ExtraNames...)
	d.add("Configuration", sevOK, fmt.Sprintf("%s (%s profile, %d certificate(s))", a.Paths.ConfigFile, cfg.Profile, len(cfg.Certificates)), "")

	if _, err := os.Stat(backup.JournalPath(a.Paths)); err == nil {
		d.add("Restore", sevWarn, "an interrupted restore is pending", "run local-https --restore FILE again (it rolls back first) or local-https --renew")
	}

	st, err := state.Load(a.Paths.StateFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			d.add("State", sevFail, err.Error(), "restore "+a.Paths.StateFile+" from a backup")
		}
		st = state.New(now)
	}
	d.st = st
	if err := renewal.CheckClock(now, st.LastRunAt, buildinfo.BuildTime()); err != nil {
		d.add("Clock", sevFail, err.Error(), "fix the system time (NTP); renewals are refused until then")
	} else {
		d.add("Clock", sevOK, now.UTC().Format("2006-01-02 15:04 MST"), "")
	}

	// Compromise ledger.
	led, lerr := a.loadLedger(st)
	switch {
	case lerr != nil && priv:
		d.add("Compromise ledger", sevFail, lerr.Error()+"; old keys are not reused and restores are refused until it is repaired",
			"repair it from the newest backup or ledger copy: local-https --repair-ledger FILE (renewals stop until then; see docs/security/ledger-repair.md)")
	case lerr != nil:
		d.add("Compromise ledger", sevInfo, "not readable without root", "")
	default:
		d.add("Compromise ledger", sevOK, fmt.Sprintf("intact, %d record(s)", len(led.Entries)), "")
	}

	store := a.store()
	root, err := store.LoadRoot(cfg.Profile)
	if err != nil {
		d.add("Root CA", sevFail, err.Error(), "restore the Root CA from a backup: local-https --restore FILE")
		return
	}
	d.checkCA(cfg, store, root, st, led, priv, now)
	d.checkModes(ctx, cfg, store, root, led, now)

	var issuer *pki.Issuer
	if is, err := store.PublicIssuer(cfg); err == nil {
		issuer = is
	} else {
		d.add("Issuer", sevFail, err.Error(), "")
	}
	d.checkCertificates(ctx, cfg, st, led, root, issuer, priv, now)
	d.checkScheduler(ctx, cfg, st, now)
	d.checkNetwork(ctx, cfg)

	if fi, err := os.Stat(legacyPihole); err == nil && fi.IsDir() && runtime.GOOS == "linux" {
		d.add("Old pihole-https files", sevInfo, legacyPihole+" from pre-1.0 pihole-https is still present; Local HTTPS does not use it", "remove it once nothing points to it")
	}
}

func (d *doctor) checkCA(cfg *config.Config, store ca.Store, root *x509.Certificate, st *state.State, led *ledger.Ledger, priv bool, now time.Time) {
	left := root.NotAfter.Sub(now)
	msg := fmt.Sprintf("%s, SHA-256 %s, expires %s", root.Subject.CommonName, pki.FingerprintColon(root), root.NotAfter.UTC().Format("2006-01-02"))
	switch {
	case left <= 0:
		d.add("Root CA", sevFail, msg+" (EXPIRED)", "create a new root: local-https --recover --root")
	case left < 365*24*time.Hour:
		d.add("Root CA", sevWarn, msg+fmt.Sprintf(" (%d days left)", int(left.Hours()/24)), "plan a new root before it expires; every device must trust it")
	default:
		d.add("Root CA", sevOK, msg, "")
	}
	if led != nil {
		if err := backup.CheckCert(led, root); err != nil {
			d.add("Root CA", sevFail, "recorded as compromised: "+err.Error(), "local-https --recover --root")
		}
	}
	if !priv {
		return
	}
	online, err := store.RootOnline(cfg.Profile)
	switch {
	case err != nil:
		d.add("Root CA key", sevFail, err.Error(), "")
	case online:
		k, err := store.RootKey(cfg.Profile).Signer()
		switch {
		case err != nil:
			d.add("Root CA key", sevFail, err.Error(), "restore it: local-https --online-root --root-backup FILE")
		case !pki.PublicKeysEqual(k.Public(), root.PublicKey):
			d.add("Root CA key", sevFail, "the key does not match the Root CA certificate", "restore the matching key from a backup")
		default:
			d.checkMode("Root CA key", store.RootKey(cfg.Profile).Path, 0o600)
			if st.RootBackup == nil {
				d.add("Root CA key", sevWarn, "ONLINE on this host and no verified backup is recorded; anyone with root here can issue certificates for any website", "local-https --backup-root (and consider --offline-root)")
			} else {
				d.add("Root CA key", sevInfo, "ONLINE on this host; last verified backup "+st.RootBackup.At.UTC().Format("2006-01-02"), "consider local-https --offline-root")
			}
		}
	default:
		since := ""
		if !st.RootOfflineAt.IsZero() {
			since = " since " + st.RootOfflineAt.UTC().Format("2006-01-02")
		}
		d.add("Root CA key", sevOK, "OFFLINE"+since, "")
	}
	if cfg.Profile != config.ProfileStandard {
		return
	}
	inter, err := store.CurrentIntermediate()
	if err != nil {
		d.add("Intermediate CA", sevFail, err.Error(), "local-https --renew-intermediate")
		return
	}
	ileft := inter.NotAfter.Sub(now)
	imsg := fmt.Sprintf("expires %s (%d days)", inter.NotAfter.UTC().Format("2006-01-02"), int(ileft.Hours()/24))
	switch {
	case inter.CheckSignatureFrom(root) != nil:
		d.add("Intermediate CA", sevFail, "not signed by this Root CA", "local-https --renew-intermediate")
	case ileft <= 0:
		d.add("Intermediate CA", sevFail, imsg+" (EXPIRED)", "local-https --renew-intermediate --root-backup FILE")
	case ileft < ca.IntermediateRenewBefore && !online:
		d.add("Intermediate CA", sevWarn, imsg+"; the root key is offline, so it is not renewed automatically", "local-https --renew-intermediate --root-backup FILE")
	default:
		d.add("Intermediate CA", sevOK, imsg, "")
	}
	if led != nil {
		if err := backup.CheckCert(led, inter); err != nil {
			d.add("Intermediate CA", sevFail, "recorded as compromised: "+err.Error(), "local-https --recover --intermediate")
		}
	}
	if scope, ok := pki.ScopeFromCertificate(inter); !ok {
		d.add("Name constraints", sevFail, "the intermediate CA has no name constraints", "local-https --renew-intermediate")
	} else {
		want, err := ca.ScopeFor(cfg)
		if err == nil && !scope.Covers(want) {
			d.add("Name constraints", sevWarn, "the intermediate CA does not cover the configured names and networks", "local-https --renew-intermediate")
		} else {
			ips := []string{}
			for _, p := range scope.IP {
				ips = append(ips, p.String())
			}
			d.secretish(scope.DNS...)
			d.add("Name constraints", sevOK, "names "+strings.Join(scope.DNS, ", ")+"; networks "+strings.Join(ips, ", "), "")
		}
	}
}

func (d *doctor) checkMode(check, path string, want uint32) {
	if runtime.GOOS == "windows" {
		return
	}
	mode, uid, _, err := keystore.FileMeta(path)
	if err != nil {
		d.add(check, sevFail, err.Error(), "")
		return
	}
	// Owned by root (or by the user running Local HTTPS, which is root in
	// production), like keystore's trusted owners.
	if mode&^want != 0 || (uid != 0 && uid != os.Geteuid()) {
		d.add(check, sevFail, fmt.Sprintf("%s has mode %04o owner uid %d; expected %04o owned by root", path, mode, uid, want), "chmod "+fmt.Sprintf("%o", want)+" "+path+" && chown root "+path)
	}
}

func (d *doctor) checkCertificates(ctx context.Context, cfg *config.Config, st *state.State, led *ledger.Ledger, root *x509.Certificate, is *pki.Issuer, priv bool, now time.Time) {
	a := d.a
	if len(cfg.Certificates) == 0 {
		d.add("Certificates", sevInfo, "none configured", "local-https --add-cert <id> --out <format>:<path>")
		return
	}
	e := &renewal.Engine{Paths: a.Paths, Cfg: cfg, State: st, Issuer: is, Now: now, ReadOnly: !priv}
	host := a.discoverHost(ctx, cfg.Identity.Tailscale)
	for _, ad := range host.Addrs {
		d.secretish(ad.IP.String())
	}
	if host.Tailscale != nil {
		d.secretish(host.Tailscale.FQDN, host.Tailscale.Short, host.Tailscale.Suffix)
	}
	var piholeEndpoints []string
	var techAddr string
	for i := range cfg.Certificates {
		c := &cfg.Certificates[i]
		name := "Certificate " + c.ID
		cs := st.Certificates[c.ID]
		if cs == nil {
			d.add(name, sevWarn, "not issued yet", "local-https --renew")
			continue
		}
		d.secretish(cs.DNSNames...)
		d.secretish(cs.IPs...)
		left := cs.NotAfter.Sub(now)
		msg := fmt.Sprintf("expires %s (%d days)", cs.NotAfter.UTC().Format("2006-01-02"), int(left.Hours()/24))
		dec := e.Decide(c, host)
		switch {
		case left <= 0:
			d.add(name, sevFail, msg+" (EXPIRED)", "local-https --renew")
		case dec.Due:
			d.add(name, sevWarn, msg+"; renewal due: "+strings.Join(dec.Reasons, "; "), "local-https --renew")
		default:
			d.add(name, sevOK, msg, "")
		}
		if f := st.Failures[c.ID]; f != nil {
			d.add(name, sevWarn, fmt.Sprintf("last %d attempt(s) failed: %s", f.Count, f.LastError), "fix the cause, then: local-https --renew")
		}
		if txn := st.Journal[c.ID]; txn != nil {
			d.add(name, sevInfo, "a deployment is pending ("+txn.Phase+")", "")
		}
		if priv {
			dir := filepath.Join(a.Paths.CertDir(c.ID), cs.Serial)
			if b, err := keystore.ReadFileSafe(filepath.Join(dir, "cert.pem"), keystore.MaxSecretFile); err == nil {
				leaf, err1 := formats.ParseCertificate(b)
				cb, err2 := keystore.ReadFileSafe(filepath.Join(dir, "chain.pem"), keystore.MaxSecretFile)
				var chain []*x509.Certificate
				if err2 == nil {
					chain, err2 = formats.ParseCertificatesPEM(cb)
				}
				if err := errors.Join(err1, err2); err != nil {
					d.add(name, sevFail, "stored certificate: "+err.Error(), "local-https --renew --force-renew --only "+c.ID)
				} else if err := pki.VerifyServerChain(leaf, chain, root, now, ""); err != nil {
					d.add(name, sevFail, "chain does not verify against the Root CA: "+err.Error(), "local-https --renew --force-renew --only "+c.ID)
				}
				d.checkMode(name+" key", filepath.Join(dir, "key.pem"), 0o600)
			}
			if led != nil {
				if err := led.Check(cs.KeySPKISHA256, cs.CertSHA256); err != nil {
					d.add(name, sevFail, "in use but recorded as compromised: "+err.Error(), "local-https --renew --only "+c.ID)
				}
			}
		}
		d.checkOutputs(name, c, cs)
		for _, k := range serviceKinds(c) {
			switch k {
			case config.KindPiholeFTL, config.KindLighttpd:
				if piholeEndpoints == nil {
					piholeEndpoints = d.piholeEndpoints(ctx)
				}
				for _, ep := range piholeEndpoints {
					d.checkServed(ctx, name+" (Pi-hole)", ep, cfg.Identity.Domain, root, cs)
				}
			case config.KindTechnitium:
				if techAddr == "" {
					techAddr = technitium.Detect(ctx, platform.Services{Runner: a.Runner}, a.unitDir()).TLSAddr
				}
				if techAddr != "" {
					d.checkServed(ctx, name+" (Technitium)", techAddr, cfg.Identity.Domain, root, cs)
				} else {
					d.add(name+" (Technitium)", sevWarn, "the Technitium HTTPS web service is not reachable on loopback", "check that Technitium is running and its web service HTTPS is enabled")
				}
			case config.KindAdGuard:
				if c.Health != nil && c.Health.Address != "" {
					d.checkServed(ctx, name+" (AdGuard Home)", c.Health.Address, cfg.Identity.Domain, root, cs)
				} else {
					d.add(name+" (AdGuard Home)", sevWarn, "AdGuard Home has not been pointed at this certificate yet", "local-https --configure")
				}
			case config.KindNginx:
				if c.Health != nil && c.Health.Address != "" {
					d.checkServed(ctx, name+" (Nginx)", c.Health.Address, cfg.Identity.Domain, root, cs)
				} else {
					d.add(name+" (Nginx)", sevInfo, "no server block using the Local HTTPS snippet was confirmed on loopback", "include the snippet in a server block, then run local-https --configure")
				}
			}
		}
		if c.Health != nil && c.Health.Address != "" {
			sn := c.Health.ServerName
			if sn == "" {
				sn = cfg.Identity.Domain
			}
			d.checkServed(ctx, name+" (health)", c.Health.Address, sn, root, cs)
		}
	}
}

func (d *doctor) checkOutputs(name string, c *config.Certificate, cs *state.CertState) {
	for _, out := range c.Outputs {
		b, err := keystore.ReadFileSafe(out.Path, keystore.MaxSecretFile)
		if errors.Is(err, os.ErrNotExist) {
			d.add(name, sevFail, "output missing: "+out.Path, "local-https --renew")
			continue
		}
		if err != nil {
			if !d.a.Privileged() {
				continue
			}
			d.add(name, sevFail, "output unreadable: "+out.Path+": "+err.Error(), "")
			continue
		}
		var leaf *x509.Certificate
		switch out.Format {
		case config.FormatPFX:
			continue // checked through the service; decoding needs the password
		case config.FormatKey:
			continue
		default:
			if certs, _, err := formats.ParseBundle(b); err == nil && len(certs) > 0 {
				leaf = certs[0]
			} else if certs, err := formats.ParseCertificatesPEM(b); err == nil && len(certs) > 0 {
				leaf = certs[0]
			}
		}
		if leaf != nil && pki.FingerprintHex(leaf) != cs.CertSHA256 {
			d.add(name, sevWarn, "output "+out.Path+" holds a different certificate than the current one", "local-https --renew (repairs deployed files)")
		}
		if out.Mode != "" && runtime.GOOS != "windows" {
			if want, err := config.ParseMode(out.Mode); err == nil {
				if mode, _, _, err := keystore.FileMeta(out.Path); err == nil && mode != want {
					d.add(name, sevWarn, fmt.Sprintf("output %s has mode %04o, configured %04o", out.Path, mode, want), "local-https --renew")
				}
			}
		}
	}
}

func (d *doctor) piholeEndpoints(ctx context.Context) []string {
	info, err := pihole.Detect(ctx, d.a.Runner, nil)
	if err != nil || !info.Present {
		d.add("Pi-hole", sevWarn, "Pi-hole is configured but not detected on this host", "")
		return []string{}
	}
	eps, err := pihole.TLSEndpoints(info.Port)
	if err != nil || len(eps) == 0 {
		d.add("Pi-hole", sevWarn, "webserver.port has no HTTPS port", "add a port with the s flag, for example: sudo pihole-FTL --config webserver.port '80o,443os,[::]:80o,[::]:443os'")
		return []string{}
	}
	out := []string{}
	for _, ep := range eps {
		out = append(out, ep.Addr)
	}
	return out
}

func (d *doctor) checkServed(ctx context.Context, check, addr, serverName string, root *x509.Certificate, cs *state.CertState) {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	served, err := deploy.CheckTLS(c, addr, serverName, root)
	switch {
	case err != nil:
		d.add(check, sevFail, "TLS check of "+addr+" failed: "+err.Error(), "local-https --renew; check the service logs")
	case pki.FingerprintHex(served) != cs.CertSHA256:
		d.add(check, sevWarn, addr+" serves a valid but older certificate", "local-https --renew (restarts the service if needed)")
	default:
		d.add(check, sevOK, addr+" serves the current certificate", "")
	}
}

func (d *doctor) checkScheduler(ctx context.Context, cfg *config.Config, st *state.State, now time.Time) {
	a := d.a
	if a.Container {
		d.add("Automatic renewal", sevOK, "container mode: the image's run loop renews certificates", "")
	} else if a.Scheduler == nil {
		method := a.hostScheduler().Detect(ctx)
		if method == "" && cfg.Scheduler.Origin != "v1" {
			d.add("Automatic renewal", sevFail, "no renewal timer or cron entry found", "local-https --configure")
		} else if method != "" {
			d.add("Automatic renewal", sevOK, method, "")
		}
	}
	limit := 26 * time.Hour
	if cfg.Profile == config.ProfileLegacyV1 {
		limit = 50 * time.Hour // v1 schedule: daily at 03:00
	}
	switch {
	case st.LastRunAt.IsZero():
		d.add("Last renewal run", sevWarn, "never", "local-https --renew")
	case now.Sub(st.LastRunAt) > limit:
		d.add("Last renewal run", sevWarn, st.LastRunAt.UTC().Format(time.RFC3339)+" (the schedule does not seem to run)", "check: systemctl list-timers local-https-renew.timer")
	default:
		d.add("Last renewal run", sevOK, st.LastRunAt.UTC().Format(time.RFC3339), "")
	}
}

func (d *doctor) checkNetwork(ctx context.Context, cfg *config.Config) {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if addrs, err := net.DefaultResolver.LookupHost(c, cfg.Identity.Domain); err != nil || len(addrs) == 0 {
		d.add("DNS", sevWarn, cfg.Identity.Domain+" does not resolve on this host", "add a local DNS record for it: local-https --dns-record (Pi-hole 6), or in your DNS server")
	} else {
		d.secretish(addrs...)
		d.add("DNS", sevOK, cfg.Identity.Domain+" resolves to "+strings.Join(addrs, ", "), "")
	}
	if cfg.Profile != config.ProfileStandard {
		return
	}
	addrs, err := d.a.addresses()
	if err != nil {
		return
	}
	prefixes := cfg.TrustedPrefixes()
	var outside []string
	for _, ad := range addrs {
		d.secretish(ad.IP.String())
		in := false
		for _, p := range prefixes {
			if p.Contains(ad.IP) {
				in = true
				break
			}
		}
		if !in && ad.IP.IsGlobalUnicast() {
			outside = append(outside, ad.IP.String())
		}
	}
	if len(outside) > 0 {
		d.add("Trusted networks", sevInfo, "addresses outside the trusted prefixes are not in certificates: "+strings.Join(outside, ", "),
			"to include them, add their prefix to network.trusted_prefixes in "+d.a.Paths.ConfigFile+" and run local-https --renew-intermediate")
	}
}

// checkModes reports the security mode (ADR 0012): the strict intermediate
// must carry critical constraints; the compatibility intermediate, when
// used, must be non-critical and exactly as narrow as its certificates.
func (d *doctor) checkModes(ctx context.Context, cfg *config.Config, store ca.Store, root *x509.Certificate, led *ledger.Ledger, now time.Time) {
	if cfg.Profile != config.ProfileStandard {
		d.add("Security mode", sevInfo, "legacy-direct (migrated v1): the root signs certificates and there are no name constraints",
			"optional: local-https --new-hierarchy (a new root with a name-constrained intermediate; see docs/migration/new-hierarchy.md)")
		if r, err := store.LoadRoot(config.ProfileStandard); err == nil {
			d.add("New hierarchy", sevInfo, "prepared (new root "+pki.FingerprintColon(r)+"); certificates still come from the v1 root",
				"once every device trusts the new root: local-https --new-hierarchy activate")
		}
		return
	}
	if mv := d.st.HierarchyMove; mv != nil && mv.ActivatedAt.IsZero() {
		d.add("New hierarchy", sevWarn, "activation did not finish; some certificates may still come from the v1 root", "local-https --new-hierarchy activate")
	} else if mv != nil && mv.OldRootSHA256 != "" {
		d.add("New hierarchy", sevInfo, "moved from the v1 root on "+mv.ActivatedAt.UTC().Format("2006-01-02"),
			"remove the v1 root (SHA-256 "+colonHex(mv.OldRootSHA256)+") from your devices if you have not yet")
	}
	ids := cfg.CompatibilityIDs()
	if inter, err := store.CurrentIntermediate(); err == nil && !inter.PermittedDNSDomainsCritical {
		d.add("Security mode", sevFail, "the strict intermediate CA's name constraints are not critical", "local-https --renew-intermediate")
	}
	if len(ids) == 0 {
		d.add("Security mode", sevOK, "strict (critical name constraints) for every certificate", "")
	} else {
		d.add("Security mode", sevInfo, "strict, with compatibility mode (non-critical name constraints) for: "+strings.Join(ids, ", "), "")
	}
	compat, err := store.CurrentLine(ca.Compatibility)
	switch {
	case err != nil && len(ids) > 0:
		d.add("Compatibility intermediate CA", sevFail, "compatibility mode is enabled but its intermediate CA is missing", "local-https --renew (root key online) or local-https --renew-intermediate --root-backup FILE")
		return
	case err != nil:
		return
	case len(ids) == 0:
		d.add("Compatibility intermediate CA", sevWarn, "exists but no certificate uses it", "local-https --renew deletes it once nothing is issued by it")
		return
	}
	left := compat.NotAfter.Sub(now)
	msg := fmt.Sprintf("expires %s (%d days)", compat.NotAfter.UTC().Format("2006-01-02"), int(left.Hours()/24))
	switch {
	case compat.CheckSignatureFrom(root) != nil:
		d.add("Compatibility intermediate CA", sevFail, "not signed by this Root CA", "local-https --renew-intermediate")
	case compat.PermittedDNSDomainsCritical:
		d.add("Compatibility intermediate CA", sevWarn, "its name constraints are critical, so it gives no compatibility", "local-https --renew-intermediate")
	case left <= 0:
		d.add("Compatibility intermediate CA", sevFail, msg+" (EXPIRED)", "local-https --renew-intermediate --root-backup FILE")
	case left < ca.IntermediateRenewBefore:
		d.add("Compatibility intermediate CA", sevWarn, msg, "local-https --renew (root key online) or local-https --renew-intermediate --root-backup FILE")
	default:
		d.add("Compatibility intermediate CA", sevOK, msg+"; covers "+describeScope(scopeOf(compat)), "")
	}
	if led != nil {
		if err := backup.CheckCert(led, compat); err != nil {
			d.add("Compatibility intermediate CA", sevFail, "recorded as compromised: "+err.Error(), "local-https --recover --intermediate")
		}
	}
	if strict, err := store.PublicIssuer(cfg); err == nil {
		host := d.a.discoverHost(ctx, cfg.Identity.Tailscale)
		if want, err := renewal.CompatibilityScope(cfg, host, strict.Scope); err == nil {
			if have := scopeOf(compat); have == nil || !have.Covers(want) || !want.Covers(*have) {
				d.add("Compatibility intermediate CA", sevWarn, "its scope differs from the names and addresses of its certificates", "local-https --renew (root key online) or local-https --renew-intermediate --root-backup FILE")
			}
		}
	}
	for _, id := range ids {
		c := cfg.Find(id)
		if c == nil || !slices.Contains(serviceKinds(c), config.KindPiholeFTL) {
			continue
		}
		if info, err := pihole.Detect(ctx, d.a.Runner, nil); err == nil && info.Present {
			if lib, why := pihole.TLSLibrary(ctx, d.a.Runner, info.FTLVersion); lib == pihole.TLSOpenSSL {
				d.add("Compatibility intermediate CA", sevInfo, "Pi-hole FTL no longer needs compatibility mode ("+why+")", "local-https --configure --strict-mode")
			}
		}
	}
}
