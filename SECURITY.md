# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue for them.

Include what you found, how to reproduce it, and the version (`kapan version`) and kernel you tested on. I will acknowledge the report within a few days and keep you informed while it is fixed. Credit in the release notes is offered unless you prefer otherwise.

## Supported versions

Fixes go into the latest release only. kapand is at v0.1 and is maintained by one person on a best-effort basis.

## Scope

In scope: the daemon, the `kapan` client and CLI, the SPA protocol in [docs/PROTOCOL.md](docs/PROTOCOL.md), the firewall rules kapand installs, and the packaging in this repository.

The documented limits in [docs/PROTOCOL.md §9](docs/PROTOCOL.md) (for example, a grant covering everyone behind the same NAT address) are known and are not vulnerabilities by themselves. A way around one of them, or a case where the documentation understates one, is in scope.
