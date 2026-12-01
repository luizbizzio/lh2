// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pihole

import (
	"bytes"
	"strings"
	"testing"
)

// v1Block reproduces v1's TMP_BLOCK heredoc (local-https.sh:1604-1613).
func v1Block(pem, preferred string) string {
	return `$SERVER["socket"] == ":443" {
    ssl.engine = "enable"
    ssl.pemfile = "` + pem + `"
}

$SERVER["socket"] == ":80" {
    url.redirect = ( "^/admin(.*)" => "https://` + preferred + `/admin$1" )
}
`
}

// TestRenderKeepsV1Blocks: v1's upsert_block (local-https.sh:659-688)
// writes a blank line before END on first install ("\n%s\n" around the
// markers) and none on updates (awk). Both are equivalent to ours and must
// be kept byte for byte, so adoption never rewrites or restarts Lighttpd.
func TestRenderKeepsV1Blocks(t *testing.T) {
	pem := "/etc/ssl/servercerts/server.pem"
	base := "server.modules = (\n        \"mod_openssl\",\n        \"mod_access\",\n)\n"
	firstInstall := base + "\n# BEGIN local-https\n" + v1Block(pem, "pi.hole") + "\n# END local-https\n"
	update := base + "# BEGIN local-https\n" + v1Block(pem, "pi.hole") + "# END local-https\n"
	for name, conf := range map[string]string{"first install": firstInstall, "update": update} {
		out, err := Render([]byte(conf), Block(pem, "pi.hole"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out, []byte(conf)) {
			t.Fatalf("%s: v1's block was rewritten:\n%s", name, out)
		}
	}
	// A real difference (another preferred host) is still applied.
	out, err := Render([]byte(firstInstall), Block(pem, "dns.home.arpa"))
	if err != nil || !strings.Contains(string(out), "https://dns.home.arpa/admin") || strings.Contains(string(out), "https://pi.hole/admin") {
		t.Fatalf("a changed block must be replaced: %v\n%s", err, out)
	}
}
