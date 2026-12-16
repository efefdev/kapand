#!/bin/sh
# Regenerates docs/demo.gif and docs/tui.png in a throwaway privileged container (needs Docker).
# Run from the repository root: sh docs/demo/record.sh
set -eu
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
docker run --rm -v "$PWD":/src -v "$out":/out -v kapand-gomod:/go/pkg/mod -v kapand-gocache:/root/.cache/go-build \
	-w /src -e CGO_ENABLED=0 golang:1.26 go build -buildvcs=false -ldflags "-X github.com/efefdev/kapand/internal/version.Version=${KAPAND_VERSION:-dev}" -o /out/ ./cmd/kapand ./cmd/kapan ./test/e2e/listener
docker build -q -t kapand-demo -f - "$out" <<'DOCKERFILE'
FROM ghcr.io/charmbracelet/vhs
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 nftables netcat-openbsd \
	&& rm -rf /var/lib/apt/lists/*
COPY kapan kapand listener /usr/local/bin/
DOCKERFILE
docker run --rm --privileged -v "$PWD/docs":/docs -w /docs/demo kapand-demo demo.tape
