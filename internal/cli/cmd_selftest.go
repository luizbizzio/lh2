// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/discovery"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/pki"
)

// Device self-test (docs/compatibility/device-checklist.md). It never uses
// the host's CA: a throwaway hierarchy lives only in memory for the run,
// and its root expires after a day.

// selftestPort is the HTTP port of the instructions page; the cases use
// the next four ports.
const selftestPort = 9440

// selftestCase is one test page.
type selftestCase struct {
	Name, Expect, Mode string
	Port               int
	chain              tls.Certificate
}

// selftest is a prepared throwaway hierarchy and its cases.
type selftest struct {
	Root  *x509.Certificate
	Host  netip.Addr
	Cases []selftestCase
}

// newSelftest builds the throwaway hierarchy for host. In-scope and
// out-of-scope cases differ only in the intermediate's permitted address
// (the host itself, or the TEST-NET-1 range 192.0.2.0/24), so a rejection
// of the out-of-scope case can only come from the name constraints.
func newSelftest(host netip.Addr, now time.Time) (*selftest, error) {
	rk, err := pki.GenerateKey(pki.KeyECDSAP256)
	if err != nil {
		return nil, err
	}
	ski, _ := pki.SubjectKeyID(rk.Public())
	root, err := pki.CreateRoot(rk, pki.RootParams{
		CommonName: fmt.Sprintf("Local HTTPS device self-test, DELETE AFTER TESTING (%x)", ski[:4]),
		Now:        now, Validity: 24 * time.Hour, MaxPathLen: 1,
	})
	if err != nil {
		return nil, err
	}
	other := netip.MustParsePrefix("192.0.2.0/24")
	if other.Contains(host) {
		other = netip.MustParsePrefix("198.51.100.0/24")
	}
	st := &selftest{Root: root, Host: host}
	specs := []struct {
		name, expect, mode string
		nonCritical        bool
		permit             netip.Prefix
	}{
		{"strict-in-scope", "loads", config.ConstraintsStrict, false, netip.PrefixFrom(host, host.BitLen())},
		{"strict-out-of-scope", "is refused", config.ConstraintsStrict, false, other},
		{"compatibility-in-scope", "loads", config.ConstraintsCompatibility, true, netip.PrefixFrom(host, host.BitLen())},
		{"compatibility-out-of-scope", "is refused", config.ConstraintsCompatibility, true, other},
	}
	for i, s := range specs {
		ik, err := pki.GenerateKey(pki.KeyECDSAP256)
		if err != nil {
			return nil, err
		}
		inter, err := pki.CreateIntermediate(root, rk, ik.Public(), pki.IntermediateParams{
			CommonName: "Local HTTPS device self-test intermediate (" + s.name + ")", Now: now, Validity: 24 * time.Hour,
			Scope: pki.Scope{DNS: []string{"selftest.invalid"}, IP: []netip.Prefix{s.permit}}, NonCriticalConstraints: s.nonCritical,
		})
		if err != nil {
			return nil, err
		}
		lk, err := pki.GenerateKey(pki.KeyECDSAP256)
		if err != nil {
			return nil, err
		}
		leaf, err := selftestLeaf(inter, ik, lk, host, now)
		if err != nil {
			return nil, err
		}
		st.Cases = append(st.Cases, selftestCase{Name: s.name, Expect: s.expect, Mode: s.mode, Port: selftestPort + 1 + i,
			chain: tls.Certificate{Certificate: [][]byte{leaf.Raw, inter.Raw}, PrivateKey: crypto.Signer(lk), Leaf: leaf}})
	}
	return st, nil
}

// selftestLeaf signs a leaf for host directly with the intermediate key,
// bypassing the issuance policy (which would refuse the out-of-scope case),
// exactly like a stolen intermediate key would be used.
func selftestLeaf(inter *x509.Certificate, ik, lk crypto.Signer, host netip.Addr, now time.Time) (*x509.Certificate, error) {
	serial, err := pki.NewSerial()
	if err != nil {
		return nil, err
	}
	ski, err := pki.SubjectKeyID(lk.Public())
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(23 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IPAddresses: []net.IP{host.AsSlice()}, SubjectKeyId: ski,
	}
	tmpl.Subject.CommonName = host.String()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, inter, lk.Public(), ik)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// pickSelftestHost chooses the address phones will use: --listen, or the
// first stable private IPv4 address of this host.
func (a *App) pickSelftestHost(o *opts) (netip.Addr, error) {
	if v := o.value("--listen"); v != "" {
		ip, err := netip.ParseAddr(v)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("--listen: %w", err)
		}
		return ip.Unmap(), nil
	}
	addrs, err := a.addresses()
	if err != nil {
		return netip.Addr{}, err
	}
	kept, _ := discovery.FilterStandard(addrs, config.NewStandard("x.invalid").TrustedPrefixes(), 20)
	for _, ip := range kept {
		if ip.Is4() {
			return ip, nil
		}
	}
	if len(kept) > 0 {
		return kept[0], nil
	}
	return netip.Addr{}, errors.New("no private LAN address found; pass --listen <address>")
}

func (a *App) cmdSelftestServer(o *opts) int {
	host, err := a.pickSelftestHost(o)
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	minutes := 30
	if v := o.value("--minutes"); v != "" {
		if minutes, err = strconv.Atoi(v); err != nil || minutes < 1 || minutes > 240 {
			a.ui.Error("--minutes must be 1-240")
			return ExitUsage
		}
	}
	st, err := newSelftest(host, a.Now())
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ctx, cancelT := context.WithTimeout(ctx, time.Duration(minutes)*time.Minute)
	defer cancelT()
	if err := st.serve(ctx, host, func() {
		a.printSelftest(st, minutes)
	}); err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	a.ui.Println("")
	a.ui.OK("Self-test stopped. The test keys existed only in memory and are gone.")
	a.ui.Warn("Remove \"%s\" from every device you installed it on.", st.Root.Subject.CommonName)
	return ExitOK
}

func (a *App) printSelftest(st *selftest, minutes int) {
	base := "http://" + net.JoinHostPort(st.Host.String(), strconv.Itoa(selftestPort))
	a.ui.Section("Device self-test (name constraints)")
	a.ui.Println("This uses a THROWAWAY test CA held only in memory, valid for 24 hours. It is")
	a.ui.Println("not your Local HTTPS CA. Install it on a test device only while testing, then")
	a.ui.Println("remove it. Follow docs/compatibility/device-checklist.md.")
	a.ui.Println("")
	a.ui.KV("1. Open on the device", base+"/")
	a.ui.KV("   Test root SHA-256", pki.FingerprintColon(st.Root))
	a.ui.Println("2. Install the test root. Before trusting it, compare the SHA-256 fingerprint the")
	a.ui.Println("   device shows for the installed certificate with the one above: the page comes")
	a.ui.Println("   over plain HTTP, so only that check proves it is this test root. Then open each page:")
	for _, c := range st.Cases {
		a.ui.Printf("   https://%s  %s (%s mode)\n", net.JoinHostPort(st.Host.String(), strconv.Itoa(c.Port)), "expected: "+c.Expect, c.Mode)
	}
	a.ui.Printf("Stops after %d minutes or with Ctrl+C.\n", minutes)
}

// serve runs the instructions page and the four cases until ctx ends.
func (st *selftest) serve(ctx context.Context, host netip.Addr, ready func()) error {
	var servers []*http.Server
	var lns []net.Listener
	closeAll := func() {
		for _, s := range servers {
			_ = s.Close()
		}
		for _, l := range lns {
			_ = l.Close()
		}
	}
	listen := func(port int) (net.Listener, error) {
		ln, err := net.Listen("tcp", net.JoinHostPort(host.String(), strconv.Itoa(port)))
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("listen on %s port %d: %w", host, port, err)
		}
		lns = append(lns, ln)
		return ln, nil
	}
	ln, err := listen(selftestPort)
	if err != nil {
		return err
	}
	servers = append(servers, &http.Server{Handler: st.indexHandler(), ReadHeaderTimeout: 10 * time.Second})
	go func(s *http.Server) { _ = s.Serve(ln) }(servers[0])
	for _, c := range st.Cases {
		ln, err := listen(c.Port)
		if err != nil {
			return err
		}
		c := c
		s := &http.Server{ReadHeaderTimeout: 10 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, "<!doctype html><title>%s</title><h1>LOADED: %s</h1><p>Expected: this page %s.</p>",
					html.EscapeString(c.Name), html.EscapeString(c.Name), html.EscapeString(c.Expect))
			})}
		servers = append(servers, s)
		tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{c.chain}, MinVersion: tls.VersionTLS12})
		go func() { _ = s.Serve(tlsLn) }()
	}
	if ready != nil {
		ready()
	}
	<-ctx.Done()
	closeAll()
	return nil
}

func (st *selftest) indexHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/root.crt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="local-https-selftest-root.crt"`)
		_, _ = w.Write(formats.EncodeCertificatesPEM(st.Root))
	})
	mux.HandleFunc("/root.cer", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="local-https-selftest-root.cer"`)
		_, _ = w.Write(st.Root.Raw)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString(`<!doctype html><meta name="viewport" content="width=device-width"><title>Local HTTPS device self-test</title>`)
		b.WriteString(`<h1>Local HTTPS device self-test</h1><p>This throwaway test CA is <b>not</b> your Local HTTPS CA. Remove it from this device after testing.</p>`)
		fmt.Fprintf(&b, `<p>Test root SHA-256: <code>%s</code></p>`, html.EscapeString(pki.FingerprintColon(st.Root)))
		b.WriteString(`<p>1. Install the test root: <a href="/root.cer">root.cer</a> (iOS, Android, Windows) or <a href="/root.crt">root.crt</a> (PEM). Before you trust it, compare the SHA-256 fingerprint your device shows for the installed certificate with the one printed on the computer (not with anything on this page, which comes over plain HTTP).</p><p>2. Open each page and note whether it loads:</p><ul>`)
		for _, c := range st.Cases {
			u := "https://" + net.JoinHostPort(st.Host.String(), strconv.Itoa(c.Port)) + "/"
			fmt.Fprintf(&b, `<li><a href="%s">%s</a> (%s mode): expected, it %s</li>`, html.EscapeString(u), html.EscapeString(c.Name), html.EscapeString(c.Mode), html.EscapeString(c.Expect))
		}
		b.WriteString(`</ul>`)
		_, _ = w.Write([]byte(b.String()))
	})
	return mux
}
