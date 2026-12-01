// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build js && wasm

// Command connect-wasm is the /connect page's parser (ADR 0008): Go's
// crypto/x509 compiled to WebAssembly. It registers
// globalThis.localHttpsConnect with parseFragment(string) and
// parseFile(Uint8Array). It has no network access of any kind.
package main

import (
	"syscall/js"
	"time"

	"github.com/luizbizzio/local-https/internal/connect"
)

func result(r *connect.Result, err error) any {
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	der := js.Global().Get("Uint8Array").New(len(r.DER))
	js.CopyBytesToJS(der, r.DER)
	return map[string]any{
		"ok":           true,
		"subject":      r.Subject,
		"organization": r.Organization,
		"notBefore":    r.NotBefore.UTC().Format(time.RFC3339),
		"notAfter":     r.NotAfter.UTC().Format(time.RFC3339),
		"sha256":       r.SHA256,
		"pem":          string(r.PEM),
		"der":          der,
		"mobileconfig": string(r.Mobileconfig),
	}
}

func main() {
	api := map[string]any{
		"parseFragment": js.FuncOf(func(_ js.Value, args []js.Value) any {
			if len(args) != 1 || args[0].Type() != js.TypeString {
				return result(nil, connect.ErrFormat)
			}
			return result(connect.ParseFragment(args[0].String(), time.Now()))
		}),
		"parseFile": js.FuncOf(func(_ js.Value, args []js.Value) any {
			if len(args) != 1 || !args[0].InstanceOf(js.Global().Get("Uint8Array")) {
				return result(nil, connect.ErrNotCert)
			}
			n := args[0].Get("length").Int()
			if n > 4*connect.MaxDER {
				return result(nil, connect.ErrTooLarge)
			}
			b := make([]byte, n)
			js.CopyBytesToGo(b, args[0])
			return result(connect.ParseFile(b, time.Now()))
		}),
	}
	js.Global().Set("localHttpsConnect", js.ValueOf(api))
	select {}
}
