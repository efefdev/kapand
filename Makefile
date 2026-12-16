# Build helpers. make build [GOARCH=arm64] [GO=scripts/go.sh for Docker]; VERSION defaults to git describe.

GO = go
GORELEASER_IMAGE = goreleaser/goreleaser:v2.20.6
GOOS = linux
GOARCH =
VERSION =
MODULE = github.com/efefdev/kapand

.PHONY: build test vet fmt e2e systemd-test release-check release-snapshot clean

# KAPAND_DOCKER_FLAGS carries the settings into scripts/go.sh's container; plain go ignores it.
build:
	@v='$(VERSION)'; \
	[ -n "$$v" ] || v=$$(git describe --tags --always --dirty 2>/dev/null) || v=dev; \
	[ -n "$$v" ] || v=dev; \
	echo "building $$v for $(GOOS) $(GOARCH)"; \
	mkdir -p bin; \
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
	KAPAND_DOCKER_FLAGS="$${KAPAND_DOCKER_FLAGS:-} -e CGO_ENABLED=0 -e GOOS=$(GOOS) -e GOARCH=$(GOARCH)" \
	$(GO) build -trimpath \
		-ldflags "-s -w -X $(MODULE)/internal/version.Version=$$v" \
		-o bin/ ./cmd/kapand ./cmd/kapan

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

# Runs the e2e test in a throwaway privileged container; the script modifies the system, so never run it directly.
e2e:
	docker run --rm --privileged -e GOFLAGS=-buildvcs=false -v "$(CURDIR)":/src -v kapand-gomod:/go/pkg/mod \
		-v kapand-gocache:/root/.cache/go-build -w /src golang:1.26 sh test/e2e/run.sh

# Runs the start/rollback/confirm/reboot test in a throwaway container with systemd as PID 1.
systemd-test:
	sh test/systemd/run.sh

# Validates .goreleaser.yaml.
release-check:
	docker run --rm --entrypoint sh -v "$(CURDIR)":/src -w /src $(GORELEASER_IMAGE) \
		-c 'git config --global --add safe.directory /src && goreleaser check'

# Builds every archive and package into dist/ without publishing anything.
release-snapshot:
	docker run --rm --entrypoint sh -v "$(CURDIR)":/src -v kapand-gomod:/go/pkg/mod \
		-v kapand-gocache:/root/.cache/go-build -w /src $(GORELEASER_IMAGE) \
		-c 'git config --global --add safe.directory /src && goreleaser release --snapshot --clean --skip=publish'

clean:
	rm -rf bin dist
