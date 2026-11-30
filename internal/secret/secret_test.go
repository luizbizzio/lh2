// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package secret

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const sample = "hunter2-very-secret"

func TestNeverPrinted(t *testing.T) {
	v := FromString(sample)
	outputs := []string{
		fmt.Sprint(v), fmt.Sprintf("%s", v), fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v),
		fmt.Sprintf("%#v", v), fmt.Sprintf("%q", v), fmt.Sprintf("%x", v), fmt.Sprintf("%X", v),
		fmt.Sprintf("%v", struct{ P Value }{v}), fmt.Sprintf("%+v", &struct{ P Value }{v}),
		fmt.Sprintf("%v", errors.New("wrapped: "+fmt.Sprint(v))),
	}
	js, err := json.Marshal(struct{ P Value }{v})
	if err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, string(js))

	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "pass", v)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "pass", v)
	outputs = append(outputs, buf.String())

	for _, o := range outputs {
		if strings.Contains(o, sample) || strings.Contains(o, fmt.Sprintf("%x", sample)) {
			t.Fatalf("secret leaked in output %q", o)
		}
		if !strings.Contains(o, Redacted) {
			t.Fatalf("output %q has no redaction marker", o)
		}
	}
}

func TestRevealAndCopies(t *testing.T) {
	src := []byte(sample)
	v := New(src)
	src[0] = 'X' // mutating the source must not change the secret
	if v.Reveal() != sample {
		t.Fatalf("Reveal = %q", v.Reveal())
	}
	b := v.Bytes()
	b[0] = 'Y'
	if v.Reveal() != sample {
		t.Fatal("Bytes() must return a copy")
	}
	if !v.Equal(FromString(sample)) || v.Equal(FromString("other")) {
		t.Fatal("Equal is wrong")
	}
	v.Destroy()
	if !v.IsZero() {
		t.Fatal("Destroy must empty the secret")
	}
}

func TestRandomShape(t *testing.T) {
	a, err := Random(32)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Random(32)
	if a.Equal(b) {
		t.Fatal("two random secrets are equal")
	}
	raw, err := base64.StdEncoding.DecodeString(a.Reveal())
	if err != nil || len(raw) != 32 {
		t.Fatalf("Random(32) must be base64 of 32 bytes (v1 format): len=%d err=%v", len(raw), err)
	}
}
