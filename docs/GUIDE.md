# kapand guide

The full manual. For a short overview and installation, see the [README](../README.md).

## How it works

kapand has three parts.

**Single Packet Authorization.** The client sends one 128-byte UDP datagram to the SPA port (62201 by default). It is a single Noise handshake message (`Noise_X_25519_ChaChaPoly_BLAKE2s`) that carries the requested port, a duration and a timestamp, and proves who sent it. The server never answers, valid knock or not: the port drops everything, so there is no ICMP port-unreachable either. The kernel copies knocks to the daemon through NFLOG; the daemon checks them and adds a short-lived entry for the sender's address to an nftables set. The packet format is in [PROTOCOL.md](PROTOCOL.md).

**Tarpit.** Optional and off by default. kapand listens on a few trap ports and answers connections with an endless slow drip: an SSH banner that never finishes, HTTP headers that never end, or random bytes. One scheduler drips to every held connection; there is no goroutine per connection.

**Dashboard.** `kapan status` and `kapan tui` talk to the daemon over a Unix socket (`/run/kapand/kapand.sock`, mode 0660, group `kapand`). Anyone who can open the socket can revoke grants and reload the config, so add only people you trust to the `kapand` group.

### The firewall model

kapand owns one nftables table, `inet kapand`, and creates and deletes only that table. It never edits any other table. Its main chain hooks into prerouting at priority -150: after connection tracking, so established connections keep working, and before destination NAT, so a port published by Docker is matched on the host port, before Docker rewrites it.

For each packet, in order:

1. Packets of an established connection pass. A grant that expires or is revoked does not cut a live session.
2. Packets routed through the host to another unicast address pass. Everything delivered to the host itself goes on, whether it is addressed to one of the host's unicast addresses, a broadcast or multicast address, an IPv6 anycast address, or an address in a VRF.
3. Knocks on the SPA port are limited per source (5 per second, bursts of 10, per IPv4 address or IPv6 /64), then globally (500 per second), copied to the daemon and dropped.
4. Traffic from trusted interfaces and `static_allow` prefixes passes.
5. A packet for a protected port is accepted only if its source address holds a grant. Everything else on a protected port is dropped and counted.
6. Anything else passes. Ports you did not list are untouched.

A second chain on the input hook sends local deliveries that prerouting took for routed traffic (for example, addresses that live in another routing table) through the same checks.

```
packet --> [kapand, prerouting -150] --> DNAT --> your other rules (UFW, firewalld, ...) --> service
              |  knock?  --> per-source and global limit --> NFLOG --> kapand --> grant set
              |  protected port, no grant --> drop
```

kapand can only subtract. Its "accept" ends kapand's own chain, not the whole firewall, so a port that your other firewall blocks stays blocked even for a client that knocked. If you run UFW or firewalld, allow each protected port there as well (`ufw allow 22/tcp`). `kapan doctor` warns about this.

When kapand is stopped, its table stays in place: protected ports stay closed and knocks are not answered, until you run `kapan remove`. While it runs, it checks its table every 3 seconds and reinstalls it if it is gone, disabled or altered.

## Requirements

- Linux with nftables (the kernel's nf_tables with NFLOG; the `nft` tool is optional). kapand is tested on kernels 6.8 and 7.0, on Ubuntu 22.04, 24.04 and 26.04. Older kernels are untested.
- systemd, for the service and the lock-out rollback timer. Without systemd you can run `kapand` yourself, but `kapan start` will not work.
- Your hosting provider's firewall, if there is one, must allow inbound UDP on the SPA port.

## Install

The README shows the release archive, the packages and `go install`. Some details:

- `packaging/install.sh` installs binaries that are already built, and downloads nothing. It must run as root on a systemd host with nf_tables. It creates the `kapand` system user and group if they are missing, installs `kapand` and `kapan` into `/usr/local/bin` and the unit into `/etc/systemd/system`, and runs `systemctl daemon-reload`. It does not enable or start the service, and you can run it again to upgrade. `install.sh --uninstall` runs `kapan remove`, deletes the unit and the binaries, and leaves `/etc/kapand` and the user in place.
- The `.deb` and `.rpm` packages install the same files (the unit goes to `/usr/lib/systemd/system`) and create the user. Removing a package stops and disables the service but does not delete the firewall table; run `sudo kapan remove` first.
- To build from source: `make build` writes static Linux binaries to `bin/`. Without a local Go, `make GO=scripts/go.sh build` builds in Docker. The client alone also builds on macOS: `go build -o kapan ./cmd/kapan`.

## Setting up

### Before you start: do not lock yourself out

Once kapand runs, a protected port is closed to everyone who has not knocked. If you protect SSH and the knock does not work (wrong key, clock skew, a provider firewall dropping UDP), you cannot get back in over the network.

- Keep one SSH session open the whole time you set this up.
- Make sure you have console access (provider console, IPMI, a monitor) before you start.
- Set `firewall.static_allow` to your management network, or `firewall.trusted_interfaces` to a VPN interface such as `tailscale0`. Traffic from them never depends on kapand. `kapan doctor` warns when you have neither.
- Use the rollback of `kapan start`, and confirm only after you have checked that you can get in.

### Step by step

1. On the server, initialise. This creates `/etc/kapand/config.toml`, the server key and the keys directory, and prints the server public key.

   ```
   sudo kapan init
   ```

2. Edit `/etc/kapand/config.toml`. The example protects `tcp/22`; list the ports you want hidden under `[[protected]]` and add `static_allow` or `trusted_interfaces`.

3. On each client, create a key. It is stored in your user config directory (`~/.config/kapan/client.key` on Linux) and never leaves the machine. The command prints the public key; running it again prints the same one.

   ```
   kapan keygen
   ```

4. On the server, enrol the client's public key and say which ports it may open. `-max-grant 10m` caps how long this key may ask for. `kapan client list` and `kapan client remove <name>` manage enrolled keys.

   ```
   sudo kapan client add laptop <client public key> -allow tcp/22
   ```

5. On the client, save a profile for the server, using the server public key from step 1. The defaults are SPA port 62201 and opening `tcp/22`. Other flags: `-spa-port`, `-open`, `-for` (default grant length in whole seconds), `-bind` and `-stun` (see Security model).

   ```
   kapan profile add myserver -host server.example.com -server-key <server public key>
   ```

6. On the server, check the host. This looks for other firewalls, Docker, VPN and VRF interfaces, NAT rules that lead to a protected port, and lock-out risks, and checks your keys.

   ```
   sudo kapan doctor
   ```

7. Start kapand.

   ```
   sudo kapan start
   ```

   `kapan start` runs the same checks and refuses to start if there is a problem. It then arms a safety timer, starts the service without enabling it at boot, and prints a warning. From another terminal, knock and open a new connection. If you get in, keep the setup:

   ```
   sudo kapan confirm
   ```

   `kapan confirm` checks that kapand is running, enables it at boot and cancels the timer. If you do not confirm within the timeout (60 seconds by default; `-timeout` accepts 10s to 1h), kapand is stopped and its table is deleted. A reboot before you confirm has the same effect, because the service is not enabled until then. If kapand fails to start, `kapan start` undoes everything at once. The timer is a transient systemd timer, armed before the rules go live, so it fires even if kapand crashes or your SSH session dies. `kapan start -no-rollback` skips it; only do that with console access.

8. Knock, then connect.

   ```
   kapan knock myserver
   ssh me@myserver
   ```

   For a TCP port, `kapan knock` checks that the port opened. If it did not, it lists the usual causes; the server never says why, but `journalctl -u kapand` does. For a UDP port the knock cannot be checked. Useful flags: `-open tcp/22`, `-for 10m`, `-bind public`, `-no-wait`.

## Configuration

[config.example.toml](../config.example.toml) shows every key with its default; `kapan init` writes it to `/etc/kapand/config.toml`. The ones you will most often touch:

| Key | Default | What it does |
|---|---|---|
| `[[protected]]` `port`, `name` | `tcp/22`, `ssh` | Ports hidden behind a knock (`tcp/22`, `udp/51820`, or `22` for TCP). The name is shown in status output. |
| `firewall.static_allow` | none | Source prefixes that are never filtered. |
| `firewall.trusted_interfaces` | none (`lo` always) | Interfaces that are never filtered. |
| `spa.port` | `62201` | UDP port for knocks. |
| `spa.default_grant` | `30s` | Grant length when the client asks for 0. |
| `spa.max_grant` | `1h` | Upper limit on any grant, at most 65535 seconds. |
| `spa.time_window` | `30s` | Accepted clock difference between client and server. |
| `spa.require_bind_ip` | `false` | Refuse knocks that do not embed the sender's own address. |
| `spa.rate_limit` | `500` | Knocks per second the kernel hands to the daemon, from all sources together. |
| `spa.rate_limit_per_source` | `5` | Knocks per second from one IPv4 address or IPv6 /64. |
| `tarpit.enabled` | `false` | Turn the tarpit on. |
| `alert.webhook.url`, `alert.telegram.*` | off | Where alerts go. |

`kapan init` sets up the files so that the service account can read them but not change them:

| Path | Owner | Mode |
|---|---|---|
| `/etc/kapand/` and `keys.d/` | `root:kapand` | 0750 |
| `config.toml`, `keys.d/*.toml` | `root:kapand` | 0640 |
| `server.key` | `kapand:kapand` | 0400 |

The daemon runs as the unprivileged `kapand` user and handles packets from the internet, so nothing that root later acts on is writable by it. Root commands refuse a config, a keys directory or a binary that anyone but root could have replaced, checking every directory up to `/`. If the config contains a webhook URL or a Telegram token, kapand refuses to start when the file is readable by others or writable by the group. Members of the `kapand` group can read the config, including an alert token in it.

### Reload or restart

`kapan reload` (or `systemctl reload kapand`, or SIGHUP) re-reads the config and the client keys. The new configuration is checked completely before anything is applied; a bad file leaves the running configuration untouched. `kapan client add` and `kapan client remove` reload for you. Live grants survive a reload.

A reload applies client keys, protected ports, `spa.time_window`, `default_grant`, `max_grant`, `require_bind_ip`, `rate_limit`, `rate_limit_per_source`, `static_allow` and `trusted_interfaces`.

These need `sudo systemctl restart kapand`: `spa.port`, `spa.nflog_group`, `spa.server_key_file`, `firewall.table`, everything under `[tarpit]`, `[ipc]` and `[alert]`. A reload with such a change keeps the old values, logs a warning and says which keys are waiting. A reload that would conflict with the running tarpit (protecting a port the tarpit still listens on) is refused.

## Tarpit

Turn it on with `tarpit.enabled = true` and list trap ports under `[[tarpit.trap]]`. Each trap has a mode:

| Mode | What the peer receives |
|---|---|
| `ssh` | An SSH banner that never finishes. |
| `http` | HTTP headers that never end. |
| `drip` | Random bytes. |

Limits: `max_conns` (4096 by default) in total, `max_per_ip` (8) per source address (an IPv6 source counts by its /64), `interval` (10s) between drips, and `max_hold` (`0s` means until the peer gives up). When the tarpit is `pressure_ratio` full (0.8), it emits a `tarpit_pressure` event. A trap port must not be a protected TCP port. Do not trap a port you use.

Cost: one file descriptor per held connection, and a little memory. In a test with 2,000 held connections, the goroutine count did not grow and the heap grew by roughly 0.6 KB per connection; kernel socket memory was not measured, and kapand sets the socket buffers to the smallest size the kernel allows. kapand refuses to start if `max_conns` plus a reserve of 256 descriptors exceeds its open-file limit (the unit sets `LimitNOFILE=16384`), so a full tarpit cannot starve the knock path. A kernel tarpit such as `xt_TARPIT` costs less; this one exists to feed the event stream and alerts.

## Operations

- `kapan status` shows a snapshot, `kapan status -json` the same as JSON. Members of the `kapand` group can run it without sudo: `sudo usermod -aG kapand you`, then log in again. The socket path comes from `ipc.socket` in the config, or `-socket`.
- `kapan tui` is the live dashboard with three panes: grants, tarpit and events. Keys: `tab` and `shift+tab` switch pane, `up`/`down` or `k`/`j`, `pgup`/`pgdown` and `home`/`end` scroll, `?` toggles help, `q`, `esc` or `ctrl+c` quits. It never queries the terminal, so it starts at once on serial consoles that do not answer such queries; that is why it uses a small built-in event loop instead of a TUI framework.
- `kapan revoke 203.0.113.7 tcp/22` closes a grant now. Connections that are already open stay open until they end; that applies to expiry as well. To cut a session, kill it on the server.
- `kapan client remove <name>` stops that key from knocking. Grants it already holds expire on their own; `kapan revoke` closes them now.
- `kapan stop` stops the daemon. Its table stays: protected ports stay closed and nobody can knock. The service stays enabled, so it starts again at boot.
- `kapan remove` stops and disables the service and deletes the table. Ports are as they were before kapand.
- `kapan doctor` can be run at any time. It also reports when the installed table differs from the configuration.
- Logs: `journalctl -u kapand`. Knocks from an enrolled key that are refused (stale clock, port not allowed) are logged at info level with the client name; knocks from unknown senders only at debug level (`-log-level debug`).
- The unit has `Type=notify` and a 30-second watchdog. The daemon feeds the watchdog only after checking its table, so systemd restarts it if it hangs or loses control of its firewall.

### Alerts

Set `[alert.webhook] url` and/or `[alert.telegram] bot_token` and `chat_id`. By default, alerts are sent for `spa_replay`, `tarpit_pressure`, `daemon_started`, `daemon_stopping` and `error`. Change the list with `alert.events`; the other kinds are `grant_issued`, `grant_revoked`, `spa_rejected`, `tarpit_opened`, `tarpit_closed` and `config_reloaded`. `spa_rejected` and `tarpit_opened` are chatty on an internet-facing host. Two alerts of the same kind for the same client (or, without a client, the same address) are at least `alert.cooldown` (5 minutes) apart. Alerts leave the machine over HTTPS, so the daemon needs DNS and CA certificates. A webhook receives each alert as a JSON POST.

## Security model and limits

The full analysis is in [PROTOCOL.md §9](PROTOCOL.md#9-security-properties-and-limits). In short:

- A knock is encrypted and authenticated. An observer cannot read which port was requested or which client sent it, a modified packet is rejected, and the server sends nothing that could be probed.
- A grant is per source address. If the client is behind NAT, everyone sharing that public address can reach the port during the grant. Keep grants short.
- An attacker on the network path can block a knock and resend the same bytes from another address. `kapan knock -bind public` asks a STUN server (`stun.cloudflare.com:3478` by default, or `-stun host:port`) for the client's public address and embeds it, and `spa.require_bind_ip = true` on the server then refuses the knock from any other address. A symmetric NAT, or a knock that leaves by a different path than the STUN query, can make that address wrong, and the server then rejects the knock. STUN is contacted only with `-bind public`.
- Whoever gets the server's private key can forge knocks to that server and decrypt knocks recorded earlier; there is no forward secrecy against that key. Each server needs its own key: servers that share one accept each other's knocks. The key is readable only by the `kapand` user (and root). A stolen client key can knock as that client, within its `-allow` list, until you remove it.
- Client and server clocks must agree within `spa.time_window`. Run NTP on both. A knock sent during the second the daemon starts has to be resent.
- The knock port is silent, but not invisible. Every knock is 128 bytes and starts with a curve point, so a determined observer can tell that kapand knocks are being sent, and can see a UDP packet followed by a connection from the same address.
- A flood with forged source addresses, each sending fewer than 5 packets a second, can still fill the global budget. At the defaults that takes more than 500 datagrams per second from at least 100 addresses, about 0.6 Mbit/s. A real knock then gets through with a probability of roughly 500 divided by the flood rate, so clients must retry; keep a `static_allow` prefix or a VPN interface as a way in that does not depend on knocks.
- `kapan knock` checks its own work: for a TCP port it opens one connection to the port and closes it, which the service may log. `-no-wait` skips the check.

## Coexistence

- **Anything that runs `nft flush ruleset`.** That deletes every table, kapand's included. Debian's stock `/etc/nftables.conf` starts with it, so reloading `nftables.service` does it. kapand reinstalls its table within 3 seconds and reports an `error` event, but protected ports are reachable during that gap and grants are lost. `kapan doctor` warns when it finds `flush ruleset` in the nftables config.
- **Docker.** Published ports that you protect are covered, because kapand matches before Docker's DNAT, on the host port. This is tested with an equivalent DNAT rule, not with Docker's own chains. Traffic to a container's own address is routed, not delivered to the host, and is not filtered.
- **Port redirects.** kapand matches the port before NAT. A rule such as `tcp dport 2222 redirect to :22` exposes a protected port 22 through 2222. `kapan doctor` warns about such rules.
- **Tailscale, WireGuard and other VPNs.** Traffic arriving on a VPN interface is filtered like any other. List the interfaces you trust in `firewall.trusted_interfaces` (for example `["tailscale0"]`). WireGuard itself already drops unauthenticated packets, so it needs no knock in front of it.
- **VRF.** Addresses in a VRF are protected through the input-hook chain. Ports published with DNAT inside a VRF are matched after translation, and `trusted_interfaces` may need to list the VRF device as well as its members. `kapan doctor` reports VRF devices.
- **UFW, firewalld and other firewalls.** kapand can only subtract. Allow each protected port there as well (`ufw allow 22/tcp`, or `firewall-cmd --permanent --add-port=22/tcp && firewall-cmd --reload`). `kapan doctor` warns about a default-drop input policy, firewalld and legacy iptables rules.
- **Proxmox and other hypervisors.** Only traffic delivered to the host is filtered, for example the Proxmox web interface on 8006 or SSH to the host. Traffic routed or bridged to guests is not. Protect guests with their own firewalls.

## Development

kapand builds and tests only on Linux. On other systems, `scripts/go.sh` runs the Go toolchain in a `golang:1.26` container:

```
scripts/go.sh vet ./...
scripts/go.sh test -race ./...
```

The tests in `internal/fw` and `internal/nflog` that touch the kernel skip themselves without privileges. To run them:

```
KAPAND_DOCKER_FLAGS="--privileged" scripts/go.sh test ./internal/fw/ ./internal/nflog/
```

The end-to-end test runs the real daemon and nftables between network namespaces. It covers init, enrolment, knocks over IPv4 and IPv6, expiry, revoke, reload, replay, a forged knock flood, a port published through DNAT, the tarpit, tampering with the table, fail-closed behaviour and `kapan remove`. It needs Docker and changes nothing on the host; never run `test/e2e/run.sh` directly on a machine you care about.

```
make e2e
```

The lock-out safety path has its own test, which boots a container with systemd as PID 1 and checks start, rollback on timeout, an unconfirmed reboot, a failed start, a confirmed reboot and the watchdog:

```
make systemd-test
```

Other targets: `make release-check` and `make release-snapshot` validate and build the release locally with goreleaser in Docker. `sh docs/demo/record.sh` regenerates the demo GIF.
