#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Compatibility file for Local HTTPS 1.x. Version 2 is a native program, not
# this script. Installed 1.x copies run "local-https --update", which reads
# only the VERSION line below from this file and then runs install.sh from
# this repository; install.sh verifies and installs the signed 2.x release.
# Keep VERSION equal to the latest stable release (tools/release/build.sh
# checks it).
# shellcheck disable=SC2034 # read by 1.x, not by this file
VERSION="2.0.0"

echo "Local HTTPS 2 is a native program; this file is not it." >&2
echo "Install or update it with:" >&2
echo "  curl -fsSL https://github.com/luizbizzio/local-https/releases/latest/download/install.sh | sh" >&2
exit 1
