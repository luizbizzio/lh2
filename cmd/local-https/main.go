// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Command local-https creates and maintains a private certificate authority
// and TLS certificates for local services.
package main

import (
	"os"

	"github.com/luizbizzio/local-https/internal/cli"
)

func main() {
	os.Exit(cli.NewDefault().Run(os.Args[1:]))
}
