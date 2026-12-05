# kapand

kapand hides the ports of a Linux server (SSH, WireGuard, anything on TCP or UDP) behind a single encrypted UDP packet, a "knock". To everyone who has not knocked, the protected ports look filtered. A client with an enrolled key sends one packet and the server opens the requested port for that client's address for a short time. Optionally, kapand also runs a TCP tarpit that holds scanners and brute-forcers on fake services at almost no cost to you.

The daemon is `kapand`. The command you use is `kapan`: it sets the server up, sends knocks, and shows a live dashboard. Both are written in Go and licensed MIT.

## How it looks

On the client:

```
$ kapan knock myserver
tcp/22 is open on 203.0.113.10.
$ ssh me@myserver
```

On the server:

```
$ sudo kapan status
$ sudo kapan tui
```

`kapan status` prints the protected ports, the open grants (who, which port, how long left) and counters. `kapan tui` is the same thing live, with an event stream.

## What it is, and what it is not

It is a way to keep a port closed to the internet while you can still reach it from wherever you happen to be, without a fixed IP or a VPN. It also takes the noise out of your logs: nobody can brute-force an SSH port they cannot connect to.

It is not a replacement for authentication. A knock decides who can *connect*; SSH or WireGuard still decides who gets *in*. Treat kapand as one more layer in front of them, not instead of them.

It is also not:

- A Fail2ban replacement. kapand does not read logs and does not ban anyone. That is out of scope for v1.
- Available on mobile. There is no phone client. `kapan` as a client also builds for macOS (see Install), but the server side runs only on Linux with nftables.
- A firewall. kapand can only close ports and then reopen them for knockers. It never opens anything your other firewall rules block (more below).

## How it works

kapand has three parts.

**Single Packet Authorization (SPA).** The client sends one 128-byte UDP datagram to the SPA port (62201 by default). It is a single Noise handshake message (`Noise_X_25519_ChaChaPoly_BLAKE2s`) that carries the requested port, a duration and a timestamp, and proves who sent it. The server never answers, whether the knock is valid or not. The port is dropped in the firewall, so it does not even return an ICMP port-unreachable. The kernel copies knocks to the daemon through NFLOG; the daemon checks them and adds a short-lived entry to an nftables set. The wire format is in [docs/PROTOCOL.md](docs/PROTOCOL.md).

**Tarpit.** Optional, off by default. kapand listens on a few "trap" ports and answers connections with an endless slow drip: an SSH banner that never finishes, HTTP headers that never end, or random bytes. A scanner that connects stays stuck instead of moving on. One scheduler handles all connections; there is no goroutine per connection.

**Dashboard.** `kapan status` and `kapan tui` talk to the daemon over a Unix socket (`/run/kapand/kapand.sock`, mode 0660, group `kapand`). Anyone who can open the socket can revoke grants and reload the config, so add only people you trust to the `kapand` group.

### The firewall model

kapand owns one nftables table of its own, `inet kapand`, and creates and deletes only that table. It never edits any other table. The base chain hooks into prerouting at priority -150: after connection tracking (so established connections keep working) and before destination NAT. That is why a Docker-published port is covered: kapand sees the original host port, before Docker rewrites it.

In order, the chain does this for each packet:

1. Established and related flows pass. A grant that expires or is revoked does not cut a live session.
2. Packets not addressed to this host pass (routed traffic, broadcast, multicast, IPv6 neighbour discovery).
3. Knocks on the SPA port are copied (rate-limited) to the daemon and then dropped.
4. Traffic from trusted interfaces and `static_allow` prefixes passes.
5. A packet for a protected port is accepted only if its source address holds a grant. Everything else on a protected port is dropped and counted.
6. Anything else is accepted. Ports you did not list are untouched.

```
packet --> [kapand: prerouting, -150] --> DNAT --> your other rules (UFW, firewalld, ...) --> service
              |  knock?  --> NFLOG --> kapand --> grant set
              |  protected port, no grant --> drop
```

**kapand can only subtract.** Its "accept" ends kapand's own chain, not the whole firewall. A port that your other firewall blocks stays blocked even for a client that knocked. If you run UFW or firewalld, a protected port must also be allowed there (`ufw allow 22/tcp`). `kapan doctor` warns about this. When kapand is stopped, its table stays in place: protected ports stay closed and knocks are not answered, until you run `kapan remove`.

## Requirements

- Linux with nftables (the kernel's nf_tables, with NFLOG; the `nft` tool is optional but useful). Kernel 4.10 or newer should work; it has been tested on kernels 6.8 and 7.0, on Ubuntu 22.04, 24.04 (also alongside UFW) and 26.04.
- systemd. It runs the service and the timer for the lock-out rollback. Without systemd you can run `kapand` yourself, but `kapan start` will not work.
- To build: Go 1.26, or Docker (see Development).
- Your hosting provider's own firewall, if there is one, must allow inbound UDP on the SPA port.

## Install

There are no release downloads or package repositories yet. Build from source:

```
git clone https://github.com/efefdev/kapand.git
cd kapand
make build
sudo packaging/install.sh
```

`make build` writes `bin/kapand` and `bin/kapan` as static Linux binaries. Without a local Go, use `make GO=scripts/go.sh build` to build in Docker. To cross-build, for example `make build GOARCH=arm64`.

`packaging/install.sh` installs binaries that are already built, and downloads nothing. It must run as root on a systemd host with nf_tables. It:

- creates the `kapand` system user and group if they are missing;
- installs `kapand` and `kapan` into `/usr/local/bin` and the unit into `/etc/systemd/system`;
- runs `systemctl daemon-reload`.

It does not enable or start the service, and you can run it again to upgrade. `sudo packaging/install.sh --uninstall` runs `kapan remove`, deletes the unit and the binaries, and leaves `/etc/kapand` and the user in place.

The client needs only `kapan`. On a Mac or any non-Linux machine: `go build -o kapan ./cmd/kapan` (the server commands print an explanation and exit there).

## Quick start

### Before you start: do not lock yourself out

Once kapand runs, a protected port is closed to everyone who has not knocked. If you protect SSH and the knock does not work (wrong key, clock skew, a provider firewall dropping UDP), you cannot get back in over the network.

- Keep one SSH session open the whole time you set this up.
- Make sure you have console access (provider console, IPMI, a monitor) before you start.
- Set `firewall.static_allow` to your management network, or `firewall.trusted_interfaces` to a VPN interface such as `tailscale0`. Traffic from them never depends on kapand. This is the safety net; `kapan doctor` warns when you have none.
- Use `kapan start`'s rollback (below) and confirm only after you have verified that you can get in.

### On the server

1. Initialise. This creates `/etc/kapand/config.toml`, the server key and the keys directory, and prints the server public key.

   ```
   sudo kapan init
   ```

2. Edit `/etc/kapand/config.toml`. The example config protects `tcp/22` only; list the ports you want hidden under `[[protected]]`, and add `static_allow` or `trusted_interfaces` as above.

   ```
   sudoedit /etc/kapand/config.toml
   ```

### On each client

3. Create the client key. It is stored in your user config directory (`~/.config/kapan/client.key` on Linux) and never leaves the machine. The command prints the public key; running it again prints the same one.

   ```
   kapan keygen
   ```

### Back on the server

4. Enrol the client's public key and say which ports it may open.

   ```
   sudo kapan client add laptop <client public key> -allow tcp/22
   ```

   Use `-max-grant 10m` to cap how long this key may ask for. `kapan client list` and `kapan client remove <name>` do what they say.

### On the client again

5. Save a profile for the server, using the server public key from step 1. The defaults are SPA port 62201 and opening `tcp/22`.

   ```
   kapan profile add myserver -host server.example.com -server-key <server public key>
   ```

   Other flags: `-spa-port`, `-open`, `-for` (default grant length) and `-bind` (see Security).

### Start it, with the rollback

6. On the server, check the host. This looks for other firewalls, Docker, VPN interfaces and lock-out risks, and checks your keys.

   ```
   sudo kapan doctor
   ```

7. Start kapand.

   ```
   sudo kapan start
   ```

   `kapan start` runs the same checks and refuses to start if there is a problem. Then it arms a safety timer, starts the service (without enabling it at boot yet), and prints a warning. **From another terminal, knock and open a new connection** to check that you can still get in. If you can, keep the setup:

   ```
   sudo kapan confirm
   ```

   `kapan confirm` checks that kapand is running, enables it at boot and cancels the timer. If you do not confirm within the timeout (60 seconds by default; `-timeout` accepts 10s to 1h), kapand is stopped and its table is deleted. The host goes back to how it was. A reboot before you confirm has the same effect, because the service is not enabled until then. If kapand fails to start at all, `kapan start` undoes everything at once and tells you to look at the journal. The timer is a transient systemd timer, not part of kapand, so it fires even if kapand crashes or your SSH session dies. It is armed before the rules go live. `kapan start -no-rollback` skips it; only do that with console access.

8. Knock, then connect.

   ```
   kapan knock myserver
   ssh me@myserver
   ```

   `kapan knock` checks that a TCP port actually opened and says so. If it did not open, it lists the usual causes. The server never says why; `journalctl -u kapand` does. Useful flags: `-open tcp/22`, `-for 10m`, `-bind auto`, `-no-wait`. For a UDP port, the knock cannot be checked, so the command just reports that it was sent.

## Configuration

[`config.example.toml`](config.example.toml) shows every key with its default and explains each one; `kapan init` writes it to `/etc/kapand/config.toml`. The ones you will actually touch:

| Key | Default | What it does |
|---|---|---|
| `[[protected]]` `port` | `tcp/22` in the example | Ports hidden behind a knock (`tcp/22`, `udp/51820`, or `22` for TCP). |
| `firewall.static_allow` | none | Source prefixes that are never filtered. |
| `firewall.trusted_interfaces` | none (`lo` always) | Interfaces that are never filtered. |
| `spa.port` | `62201` | UDP port for knocks. |
| `spa.default_grant` | `30s` | Grant length when the client asks for 0. |
| `spa.max_grant` | `1h` | Upper limit on any grant. At most 65535 seconds. |
| `spa.time_window` | `30s` | Accepted clock difference between client and server. |
| `spa.require_bind_ip` | `false` | Refuse knocks that do not embed the client's own address. |
| `spa.rate_limit` | `20` | Knocks per second the kernel hands to the daemon. |
| `tarpit.enabled` | `false` | Turn the tarpit on. |
| `alert.webhook.url`, `alert.telegram.*` | off | Where alerts go. |

`kapan init` sets up the files so that the service account can read them but not change them:

| Path | Owner | Mode |
|---|---|---|
| `/etc/kapand/` and `keys.d/` | `root:kapand` | 0750 |
| `config.toml`, `keys.d/*.toml` | `root:kapand` | 0640 |
| `server.key` | `kapand:kapand` | 0400 |

The daemon runs as the unprivileged `kapand` user and handles packets from the internet, so nothing root later acts on is writable by it. Root commands refuse a config that anyone but root could have written. If the config contains a webhook URL or Telegram token, kapand refuses to start when the file is readable by others or writable by the group. Members of the `kapand` group can use the control socket (status, revoke, reload) and read the config, including an alert token in it.

### Reload or restart

`kapan reload` (or `systemctl reload kapand`, or SIGHUP) re-reads the config and the client keys. The new file is checked completely before anything is applied, and a bad file leaves the running configuration untouched. `kapan client add` and `kapan client remove` reload for you. Live grants survive a reload.

A reload applies: client keys, protected ports, `spa.time_window`, `default_grant`, `max_grant`, `require_bind_ip`, `rate_limit`, `static_allow` and `trusted_interfaces`.

These need `sudo systemctl restart kapand`: `spa.port`, `spa.nflog_group`, `spa.server_key_file`, `firewall.table`, everything under `[tarpit]`, `[ipc]` and `[alert]`. A reload with such a change keeps the old values, logs a warning and says which keys are waiting.

## Tarpit

Turn it on with `tarpit.enabled = true` and list trap ports under `[[tarpit.trap]]`. Each trap has a mode:

| Mode | What the peer receives |
|---|---|
| `ssh` | An SSH banner that never finishes. |
| `http` | HTTP headers that never end. |
| `drip` | Random bytes. |

Limits: `max_conns` (4096 by default, at most 65536) in total, `max_per_ip` (8) per source address (an IPv6 source counts by its /64), `interval` (10s) between drips, and `max_hold` (`0s` = until the peer gives up). When the tarpit is `pressure_ratio` full (0.8), it emits a `tarpit_pressure` event. A trap port must not be a protected TCP port, or it would shadow the real service. Do not trap a port you use.

What it costs you: one file descriptor per held connection (the unit sets `LimitNOFILE=16384`; raise it if you set `max_conns` above that), and a little memory. There is no goroutine per connection. In a test with 2,000 held connections the goroutine count did not grow, and the heap grew by roughly 0.6 KB per connection. Kernel socket memory was not measured; kapand sets the socket buffers to the smallest size the kernel allows.

## Operations

- `kapan status` shows a snapshot, `kapan status -json` the same as JSON. Members of the `kapand` group can run it without sudo: `sudo usermod -aG kapand you`, then log in again.
- `kapan tui` is the live dashboard with three panes: grants, tarpit and events. Keys: `tab` and `shift+tab` switch pane, `up`/`down` or `k`/`j`, `pgup`/`pgdown`, `home`/`end` scroll, `?` toggles help, `q`, `esc` or `ctrl+c` quits.
- `kapan revoke 203.0.113.7 tcp/22` closes a grant now. Connections that are already open stay open until they end, and that applies to expiry as well. To cut a session, kill it on the server.
- `kapan client remove <name>` stops that key from knocking. Grants it already holds expire on their own; use `kapan revoke` to close them now.
- `kapan stop` stops the daemon. Its firewall table stays: protected ports stay closed and nobody can knock. The service stays enabled, so it starts again at boot.
- `kapan remove` stops and disables the service and deletes the table. Ports are as they were before kapand.
- `kapan doctor` can be run at any time. It also reports when the installed table differs from the configuration.
- Logs: `journalctl -u kapand`. Knocks from an enrolled key that are refused (stale clock, port not allowed) are logged at info level with the client name; junk from unknown senders only at debug level. Start the daemon with `-log-level debug` to see them.
- The unit has `Type=notify` and a 30-second watchdog; systemd restarts the daemon if it hangs or dies.

### Alerts

Set `[alert.webhook] url` and/or `[alert.telegram] bot_token` and `chat_id`. Alerts are sent for these events by default: `spa_replay`, `tarpit_pressure`, `daemon_started`, `daemon_stopping` and `error`. Change the list with `alert.events`; the other kinds are `grant_issued`, `grant_revoked`, `spa_rejected`, `tarpit_opened`, `tarpit_closed` and `config_reloaded`. `spa_rejected` and `tarpit_opened` are chatty on an internet-facing host. Two alerts of the same kind for the same address are at least `alert.cooldown` (5 minutes) apart. Alerts leave the machine over HTTPS, so the daemon needs DNS and CA certificates. A webhook receives each alert as a JSON POST.

## Security model and limits

The full analysis is in [docs/PROTOCOL.md](docs/PROTOCOL.md), section 9. The short version:

- A knock is encrypted and authenticated. A passive observer cannot read which port is requested or which client sent it, any change to the packet is rejected, and the server sends no reply that could be probed.
- **A grant is per source address.** If the client is behind NAT, everyone sharing that public address can reach the port during the grant. Keep grants short.
- **An attacker on the network path** can block your knock and resend the same bytes from another address, and get the grant. Using `-bind auto` (or a fixed address) on the client together with `spa.require_bind_ip = true` on the server defeats this, but it breaks clients behind NAT, because they do not know their public address.
- **The server key matters.** Whoever gets the server's private key can forge knocks to that server, and can decrypt knocks that were recorded earlier (there is no forward secrecy against that key). The key is mode 0400, owned by the `kapand` user; nobody else can read it. A stolen client key can knock as that client, within its `-allow` list, until you remove it.
- **Clocks must agree.** Client and server clocks must be within `spa.time_window` (30 seconds by default). Run NTP on both. The replay cache is in memory, so a knock captured within the window before a daemon restart can be replayed once after it.
- **The knock port is silent, but not invisible.** The first 32 bytes of a knock are a raw curve point, and every knock is exactly 128 bytes. A determined observer can tell that kapand knocks are being sent, and traffic analysis can see a UDP packet followed by a TCP connection from the same address. The protocol hides what you ask for, not that you asked.
- A flood of junk can crowd out real knocks while it lasts; the kernel rate limit bounds the work the daemon does.
- SPA only hides a port. The protected service must still authenticate its users.
- **Limits on a key holder.** One key can hold at most 256 grants at a time, and the kernel sets hold at most 65536 grants per address family, so a single enrolled key cannot crowd out the others by knocking from many source addresses.
- **`kapan knock` checks its own work.** For a TCP port it makes one connection to the opened port and closes it, which the service may log (sshd records a pre-authentication disconnect). `-no-wait` skips the check. "Open" only means something completed the TCP handshake.

## Coexistence

- **Anything that runs `nft flush ruleset`.** That deletes every table, kapand's included. Debian's stock `/etc/nftables.conf` starts with it, so reloading `nftables.service` does this. kapand checks its table every 3 seconds, reinstalls it if it is gone or altered, and reports an `error` event (sent as an alert by default). Protected ports are reachable during that gap and open grants are lost, so remove the cause: `kapan doctor` warns when it finds `flush ruleset` in the nftables config.
- **Docker.** Published ports that you protect are covered, because kapand matches before Docker's DNAT, on the host port. This is tested with an equivalent DNAT rule, not with Docker's own chains. Traffic to a container's own address is routed, not addressed to the host, and is not filtered. `kapan doctor` reports when it sees Docker.
- **Tailscale, WireGuard and other VPN interfaces.** Interface traffic is filtered like any other. List the interfaces you trust in `firewall.trusted_interfaces` (for example `["tailscale0"]`); then everything arriving on them bypasses SPA. `kapan doctor` lists tunnel and bridge interfaces that are not trusted. If you want to hide the WireGuard port itself, protect `udp/51820` and knock before the tunnel comes up.
- **UFW, firewalld and other firewalls.** As above, kapand can only subtract. Allow each protected port there as well (`ufw allow 22/tcp`, or `firewall-cmd --permanent --add-port=22/tcp && firewall-cmd --reload`). `kapan doctor` warns about a default-drop input policy, firewalld and legacy iptables rules.
- **Proxmox and other hypervisors.** kapand filters only traffic addressed to the host's own addresses, for example the Proxmox web interface on 8006 or SSH to the host. Traffic routed or bridged to guests is not filtered, whatever the protected list says. Protect the guests with their own firewalls.

## Development

kapand builds and tests only on Linux. On any other machine, `scripts/go.sh` runs the Go toolchain inside a `golang:1.26` Docker container:

```
scripts/go.sh build ./...
scripts/go.sh test ./...
```

With a local Go on Linux, `make test`, `make vet` and `make fmt` do the same. `make build` writes `bin/kapand` and `bin/kapan`.

The tests in `internal/fw` and `internal/nflog` that touch the real kernel skip themselves without privileges. To run them, give the container enough rights:

```
KAPAND_DOCKER_FLAGS="--privileged" scripts/go.sh test ./internal/fw/ ./internal/nflog/
```

The end-to-end test runs the real daemon and real nftables between two network namespaces joined by a veth pair, and exercises init, enrol, knock, expiry, revoke, reload, the tarpit, fail-closed behaviour and `kapan remove`. It needs Docker, and changes nothing on the host:

```
make e2e
```

It installs packages and writes `/etc/kapand` inside the container, so never run `test/e2e/run.sh` directly on a machine you care about.

The end-to-end test also covers a published port: a DNAT rule forwards a host port to a service in another namespace, as `docker run -p` does, and the test checks that the port is hidden until a knock. Docker itself is not part of the test.

The lock-out safety path has its own test, which boots a container with systemd as PID 1 and checks start, rollback on timeout, an unconfirmed reboot (the host comes back without kapand), a failed start, a confirmed reboot (kapand comes back), and the watchdog:

```sh
make systemd-test
```

The wire protocol is specified in [docs/PROTOCOL.md](docs/PROTOCOL.md) precisely enough to write another client.

## Status

This is v0.1. It is new, it has not been audited, and it has been tested on two kernels (6.8 and 7.0) and three Ubuntu releases (22.04, 24.04 and 26.04). The cryptography is the Noise framework with standard primitives and the packet format is documented, but no outside party has reviewed the code. Do not make kapand your only line of defence, keep console access to your machines, and use the rollback when you first turn it on.

## License

MIT. See [LICENSE](LICENSE).
