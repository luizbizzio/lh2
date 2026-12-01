# syntax=docker/dockerfile:1
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Local HTTPS in a container: a static binary on an empty base image,
# running as an unprivileged user, with all state on the /data volume.
#
#   docker run --rm -v local-https:/data IMAGE --install --domain home.lan --yes
#   docker run --rm -v local-https:/data IMAGE --add-cert web --name web.home.lan \
#       --no-host-identity --out bundle:/data/exports/web.pem
#   docker run -d --name local-https -v local-https:/data IMAGE        (renewal loop)
#
# Other containers mount /data/exports read-only. The image has no shell,
# no package manager and no Docker socket; --update is disabled (pull a
# newer image instead). Built and tested in CI; never pushed without the
# maintainer's approval.

FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=2.0.0-dev
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X github.com/luizbizzio/local-https/internal/buildinfo.Version=${VERSION}" \
      -o /out/local-https ./cmd/local-https \
 && mkdir -p /out/data/exports /out/tmp \
 && chown -R 65532:65532 /out/data && chmod 0750 /out/data && chmod 0755 /out/data/exports \
 && chmod 1777 /out/tmp

FROM scratch
COPY --from=build /out/local-https /local-https
COPY --from=build /out/tmp /tmp
COPY --from=build --chown=65532:65532 /out/data /data
ENV LOCAL_HTTPS_DATA_DIR=/data \
    LOCAL_HTTPS_NONINTERACTIVE=1
USER 65532:65532
VOLUME ["/data"]
ENTRYPOINT ["/local-https"]
CMD ["run"]
