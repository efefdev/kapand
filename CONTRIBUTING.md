# Contributing

Bug reports, test results from other distributions and kernels, and small focused pull requests are welcome. For security problems, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## Building and testing

kapand builds and tests only on Linux. On other systems, `scripts/go.sh` runs the Go toolchain in a `golang:1.26` container.

```sh
scripts/go.sh vet ./...
scripts/go.sh test -race ./...
make e2e            # real daemon and nftables between network namespaces, in Docker
make systemd-test   # start, rollback, confirm and reboot under systemd, in Docker
```

Tests that touch the kernel skip themselves without privileges; `KAPAND_DOCKER_FLAGS="--privileged" scripts/go.sh test ./internal/fw/ ./internal/nflog/` runs them.

## Pull requests

- Keep a change to one concern, with a test that fails without it.
- Run `gofmt`, `go vet` and the tests above before opening the request.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): `fix(fw): ...`, `docs: ...`.
- Changes to the wire protocol need a matching change to [docs/PROTOCOL.md](docs/PROTOCOL.md).
