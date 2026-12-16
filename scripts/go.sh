#!/bin/sh
# Runs the Go toolchain in Docker: scripts/go.sh build ./...
# KAPAND_DOCKER_FLAGS adds docker flags, e.g. --privileged for the integration tests.
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC2086
exec docker run --rm ${KAPAND_DOCKER_FLAGS:-} \
	-v "$root":/src \
	-v kapand-gomod:/go/pkg/mod \
	-v kapand-gocache:/root/.cache/go-build \
	-e GOFLAGS=-buildvcs=false \
	-w /src golang:1.26 go "$@"
