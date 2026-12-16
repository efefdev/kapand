# kapand

kapand hides the services on a Linux server behind a single encrypted UDP packet. The ports you choose (SSH, an admin panel, anything on TCP or UDP) are dropped for everyone. A client with an enrolled key sends one packet, a "knock", and the server opens the port for that client's address for a short time.

It is Single Packet Authorization in the tradition of [fwknop](https://github.com/mrash/fwknop), built for current Linux: it runs its own nftables table, gives every client its own key pair, and undoes itself if you do not confirm that you can still log in. An optional TCP tarpit holds scanners on fake services.

*kapan* is Turkish for "trap". `kapand` is the daemon and `kapan` is the command-line tool.

![A knock opens port 22, then the live dashboard](docs/demo.gif)

> kapand is v0.1, has one maintainer and has not had an outside security review. Run it in front of SSH keys, never instead of them.

## Install

The server needs Linux with nftables and systemd. Download a release from the [releases page](https://github.com/efefdev/kapand/releases), check it, and install:

```sh
curl -fsSLO https://github.com/efefdev/kapand/releases/download/v0.1.0/kapand_0.1.0_linux_amd64.tar.gz
curl -fsSLO https://github.com/efefdev/kapand/releases/download/v0.1.0/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify kapand_0.1.0_linux_amd64.tar.gz --repo efefdev/kapand   # optional
tar xzf kapand_0.1.0_linux_amd64.tar.gz && cd kapand_0.1.0_linux_amd64
sudo ./packaging/install.sh ./kapand ./kapan
```

`.deb` and `.rpm` packages are on the same page (`sudo apt install ./kapand_0.1.0_linux_amd64.deb`). Neither the script nor the packages start the service; `kapan start` does that, below.

The client is `kapan` alone. On macOS, take the `darwin` archive from the releases page, or use Go:

```sh
go install github.com/efefdev/kapand/cmd/kapan@latest
```

To build from source: `git clone`, then `make build` (Go 1.26, or `make GO=scripts/go.sh build` with Docker only).

## Quick start

A protected port is closed to you too until your knock works. Keep an SSH session open while you set this up, make sure you have console access, and set `firewall.static_allow` or `firewall.trusted_interfaces` in the config as a way in that never depends on kapand. [The guide](docs/GUIDE.md#before-you-start-do-not-lock-yourself-out) explains why.

On the client, create a key:

```sh
kapan keygen                       # prints the client public key
```

On the server:

```sh
sudo kapan init                    # writes /etc/kapand/config.toml, prints the server public key
sudoedit /etc/kapand/config.toml   # list ports under [[protected]], add static_allow
sudo kapan client add laptop <client public key> -allow tcp/22
sudo kapan doctor                  # checks for conflicts and lock-out risks
sudo kapan start                   # rolls back in 60 seconds unless confirmed
```

On the client, knock and connect:

```sh
kapan profile add myserver -host server.example.com -server-key <server public key>
kapan knock myserver
ssh me@myserver
```

If you got in, run `sudo kapan confirm` on the server. If you do not, kapand stops and removes its rules by itself.

## Why not fwknop, or a VPN?

[fwknop](https://github.com/mrash/fwknop) is the mature SPA implementation, packaged by Debian, Ubuntu and others, and a good choice if it fits your setup. kapand makes different choices:

- It manages a native nftables table of its own. fwknop drives iptables, firewalld, ipfw or pf, and works on nftables systems through the iptables compatibility layer; native support has been [requested since 2013](https://github.com/mrash/fwknop/issues/107).
- Every client has its own X25519 key pair and the server stores only public keys. fwknop's usual mode uses symmetric keys that the server also holds; its asymmetric mode uses GnuPG.
- Knocks are one Noise handshake message: the requested port and the identity of the sender are both encrypted.
- `kapan start` arms a rollback timer, so a mistake in the setup does not lock you out.
- It matches before destination NAT, so ports published by Docker are covered.
- It is two static Go binaries. fwknopd sniffs with libpcap by default; kapand gets knocks from the kernel through NFLOG.

It also uses fwknop's default port, 62201, so firewall rules at your hosting provider can stay as they are. fwknop has fifteen years of use behind it and supports more platforms; kapand does not try to match that.

A VPN such as WireGuard or Tailscale solves a larger problem. If you already reach your servers through one, keep your services behind it and add its interface to `trusted_interfaces`. WireGuard already ignores packets that are not authenticated, so it does not need kapand in front of it. kapand is for reaching ordinary services like SSH from any machine, without a tunnel client or a coordination server.

## Security model

- A grant is for a source address. Everyone behind the same NAT address can reach the port while it is open, so keep grants short.
- An attacker on the network path can block a knock and resend it from another address. `kapan knock -bind public` embeds the client's public address, found over STUN, and `spa.require_bind_ip = true` on the server then refuses the knock from anywhere else.
- Anyone with the server's private key can forge knocks to that server and read knocks recorded earlier. Each server needs its own key.
- Client and server clocks must agree within 30 seconds. Run NTP on both.
- kapand fails closed: if the daemon stops, protected ports stay closed. Keep `static_allow` or a VPN interface as a second way in.

The full analysis, including what an attacker can still do, is in [docs/PROTOCOL.md](docs/PROTOCOL.md#9-security-properties-and-limits).

## When not to use it

- You already reach your servers through a VPN.
- Many people share one public address and must not reach each other's services.
- You cannot keep a second way in, such as a console or a VPN, while you set it up.
- The host has no nftables or no systemd.

## Documentation

- [Guide](docs/GUIDE.md): how it works, configuration, the tarpit, operations, and running next to UFW, Docker and VPNs.
- [Protocol](docs/PROTOCOL.md): the packet format and the security analysis.
- [config.example.toml](config.example.toml): every setting with its default.

Security problems: see [SECURITY.md](SECURITY.md). Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
