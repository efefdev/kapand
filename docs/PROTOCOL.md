# kapand SPA protocol, version 1

This document specifies the Single Packet Authorization (SPA) wire protocol
used by kapand. It is precise enough to write an independent client. The
reference implementation is `internal/spa` (packet construction and
verification) and `internal/keys` (key encoding and the client registry).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Overview

A client that wants a protected port opened sends **one UDP datagram** (a
"knock") to the server's SPA port (62201 by default). The datagram is a single
Noise handshake message that encrypts and authenticates a small request. If the
request is valid, the server opens the requested port in its firewall for the
packet's source address for a limited time.

The server **never replies**, whether the knock is accepted or rejected. The SPA
port silently drops every datagram: it looks filtered, not closed (no ICMP
port-unreachable is sent).

## 2. Keys

All keys are X25519 (RFC 7748) keys of 32 bytes.

- The **server** has one static key pair. Its public key is distributed to
  clients out of band. Every server MUST have its own static key (see §9,
  limit 10).
- Each **client** has its own static key pair. Its public key is registered on
  the server, one file per client in the keys directory (see §8). Client private
  keys never leave the client.

Text form: standard base64 with padding (RFC 4648 §4), 44 characters, the same
form WireGuard uses. Decoders MUST reject non-canonical encodings (non-zero
padding bits). Public keys that are low-order points (including the all-zero
key) MUST be rejected wherever a key is configured.

## 3. Noise parameters

| Parameter     | Value                                  |
|---------------|----------------------------------------|
| Protocol name | `Noise_X_25519_ChaChaPoly_BLAKE2s`     |
| Pattern       | `X` (one-way, Noise spec rev. 34 §7.4) |
| Prologue      | the 13 ASCII bytes `kapand-spa-v1`     |
| PSK           | none                                   |
| Initiator     | client                                 |
| Responder     | server                                 |

The `X` pattern is:

```
X:
  <- s
  ...
  -> e, es, s, ss
```

The responder's static key `s` is a pre-message: the client knows it in
advance, and it is mixed into the handshake hash before the first message. The
client sends exactly one message and the handshake ends. The transport cipher
states produced by `Split()` are discarded; no further messages exist.

Each knock MUST use a freshly generated ephemeral key pair from a
cryptographically secure random source. Reusing an ephemeral key makes the
second knock a replay (§6.2) and is rejected. Worse, both DH results and the
handshake hash up to the payload depend only on the keys, so reusing an
ephemeral key with a different payload reuses the ChaCha20-Poly1305 key and
nonce: an observer learns the XOR of the two payloads and can forge payloads
under that key once the first knock's replay entry has expired. A broken
client random number generator is therefore fatal for that client's knocks.

### 3.1 Message construction

Following the Noise specification with `HASHLEN = 32` (the protocol name is
exactly 32 bytes and is used as the initial `h` and `ck` without padding or
hashing):

1. `h = ck = "Noise_X_25519_ChaChaPoly_BLAKE2s"`
2. `h = BLAKE2s(h || "kapand-spa-v1")`
3. `h = BLAKE2s(h || rs)` — the server's static public key
4. **e**: generate `e`; output `e.pub` (32 bytes); `h = BLAKE2s(h || e.pub)`
5. **es**: `ck, k = HKDF(ck, X25519(e.priv, rs))`, `n = 0`
6. **s**: `c = ChaChaPoly(k, n=0, ad=h, s.pub)`; output `c` (48 bytes); `h = BLAKE2s(h || c)`
7. **ss**: `ck, k = HKDF(ck, X25519(s.priv, rs))`, `n = 0`
8. **payload**: `c = ChaChaPoly(k, n=0, ad=h, payload)`; output `c` (48 bytes)

HKDF is the Noise HKDF over HMAC-BLAKE2s. The ChaChaPoly nonce is 4 zero bytes
followed by the 64-bit counter in little-endian order (IETF ChaCha20-Poly1305,
RFC 8439).

The test `TestInteropIndependentNoise` in `internal/spa` implements these
steps from scratch on top of the `golang.org/x/crypto` primitives (the same
primitives `github.com/flynn/noise` uses, so it is not independent at that
level) and checks that the packet kapand builds through `flynn/noise` is
byte-identical for one fixed input, the vector in Appendix A.
`TestReferenceNoiseXVectors` checks that from-scratch implementation against
two of `flynn/noise`'s published `Noise_X_25519_ChaChaPoly_BLAKE2s` vectors
(`vectors.txt`: empty prologue with payload `test_msg_0`, and prologue
`notsecret` with an empty payload); both match.

## 4. Packet layout

Every knock is exactly **128 bytes**. Datagrams of any other length MUST be
rejected without further processing.

| Offset | Size | Content                                                |
|-------:|-----:|--------------------------------------------------------|
|      0 |   32 | client ephemeral public key, cleartext                 |
|     32 |   48 | client static public key, encrypted (32) + tag (16)    |
|     80 |   48 | payload, encrypted (32) + tag (16)                     |

## 5. Payload

32 bytes; multi-byte integers are big-endian.

| Offset | Size | Field     | Rules                                                                    |
|-------:|-----:|-----------|--------------------------------------------------------------------------|
|      0 |    1 | version   | MUST be `1`                                                              |
|      1 |    1 | flags     | bit 0: bind address present. All other bits MUST be 0                    |
|      2 |    1 | protocol  | IANA protocol number: `6` (TCP) or `17` (UDP)                             |
|      3 |    1 | reserved  | MUST be 0                                                                |
|      4 |    2 | port      | MUST be non-zero                                                         |
|      6 |    2 | duration  | requested grant length in seconds; `0` = server default                  |
|      8 |    8 | timestamp | Unix time in seconds when the knock was made; MUST be < 2^63             |
|     16 |   16 | bind addr | IPv6 address; IPv4 as v4-mapped (`::ffff:a.b.c.d`). See below            |

Bind address rules:

- If flag bit 0 is clear, all 16 bytes MUST be zero.
- If flag bit 0 is set, the address (after converting a v4-mapped address to
  IPv4) MUST NOT be unspecified (`::` or `0.0.0.0`).

A payload that violates any rule is malformed and MUST be rejected. A future
version that needs more fields will change the version byte and, because the
prologue also carries the version, the prologue.

## 6. Verification

The server processes each received datagram with the following steps, in
order. Each step fails closed: on failure the packet is dropped, nothing is
sent, and later steps do not run.

| # | Check | Failure |
|---|-------|---------|
| 1 | Datagram length is exactly 128 bytes, and the source address is valid. | `ErrMalformed` |
| 2 | The Noise message is read as responder with the server's static key. Any failure — authentication tag mismatch, or an X25519 result of all zeros (low-order ephemeral or static key) — rejects the packet. | `ErrDecrypt` |
| 3 | The decrypted client static key is looked up in the client registry (exact 32-byte match). | `ErrUnknownClient` |
| 4 | The payload is validated per §5. | `ErrMalformed` |
| 5 | Freshness: `|now − timestamp| ≤ time_window` (default 30 s, configurable). | `ErrStale` |
| 6 | The requested protocol/port is one of the server's protected ports. | `ErrNotProtected` |
| 7 | The requested protocol/port is in this client's `allow` list. | `ErrNotPermitted` |
| 8 | Bind address: if present it MUST equal the datagram's source address (v4-mapped sources are compared as IPv4). If absent and the server sets `require_bind_ip`, reject. | `ErrBindMismatch` / `ErrBindRequired` |
| 9 | Replay: the timestamp must be newer than every knock the cache has forgotten and than the server's start, and the 32-byte ephemeral key (bytes 0–31) must not be in the replay cache; it is then inserted (§6.2). | `ErrStale` / `ErrReplay` / `ErrReplayCacheFull` |
| 10 | Grant length is computed (§6.1) and the port is opened for the source address. | — |

Steps 6–8 need no state and run before step 9, so only a knock that will be
granted uses up its replay entry: a copy refused for its port or bind address
does not burn the original.

From step 4 onwards the server knows which registered client sent the packet
and reports the client's name with any rejection, so operators can be alerted,
for example, to an authentic packet being replayed.

Step 2 only needs the server's own key. Anyone can therefore produce a packet
that passes step 2 using a key pair of their own; such packets stop at step 3.
Steps 1 and 2 cost the server up to two X25519 operations per datagram (about
0.1 ms on one core). The kernel limits the datagrams delivered to the daemon:
at most `rate_limit_per_source` per second (default 5, burst 10) from one IPv4
address or IPv6 /64, and at most `rate_limit` per second (default 500, burst
1000) from all sources together.

### 6.1 Grant length

```
ttl = requested_duration          if non-zero
      default_grant               otherwise           (default 30 s)
ttl = min(ttl, client.max_grant)  if the client has max_grant set
ttl = min(ttl, max_grant)         if the server's max_grant is non-zero (default 1 h)
ttl = max(ttl, 1 s)
```

The duration field can request at most 65535 s (about 18 h).

### 6.2 Replay protection

The ephemeral public key is used as the replay identifier. It is bound into
the handshake hash at step 4 of §3.1, so changing any bit of it (including the
high bit that X25519 itself ignores) makes decryption fail; an attacker cannot
create a second valid encoding of a captured packet.

- An identifier is inserted only after steps 1–8 have passed, i.e. only for
  authentic, fresh packets from registered clients that will be granted.
  Outsiders cannot add entries.
- An entry is kept until the packet's own timestamp `T` is outside the time
  window by the server's wall clock: it is removed once `now > T + W + 5 s`
  under the window `W` in force at that moment. A packet is accepted only
  while `|now − T| ≤ W`, so while its entry exists a copy is a replay, and
  after removal the copy is stale.
- Removing an entry raises a floor to its timestamp; any later packet whose
  timestamp is at or below the floor is rejected as stale. So neither a
  backward step of the server clock nor a narrower-then-wider `time_window`
  can make a forgotten packet acceptable again. The cost: after the clock
  steps back by more than `W + 5 s`, knocks whose timestamps are older than
  the newest forgotten knock are refused until the clock catches up.
- The floor starts at the daemon's start time (whole seconds), so a knock
  captured before a restart cannot be replayed after it. The cost: a knock
  stamped in the second the daemon started, or before, must be sent again.
- The cache holds at most 262144 entries (about 34 MiB when full, 135 bytes
  per entry). When it is full, new packets are rejected (fail closed) instead
  of evicting entries that may still be replayable. While the clock runs
  forward an entry lives at most `2 × time_window + 5 s` after insertion,
  since an accepted timestamp is at least `now − W`. Insertions are bounded
  by the kernel's global limit, not the per-source one, because a key holder
  can knock from many source addresses (and the per-client cap of 256 live
  grants does not stop refreshes of the same grant). The bound is therefore
  `rate_limit × (2 × time_window + 5 s) + 2 × rate_limit` (the burst) entries.
  With the defaults (500/s, 30 s) that is 33,500 entries, 13 % of the
  capacity. The configuration validator rejects any `rate_limit` /
  `time_window` combination over the capacity and names the largest
  acceptable `rate_limit` (431/s at the maximum window of 5 minutes).
  A backward clock step lengthens entry lifetimes by the size of the step;
  if that fills the cache, knocks are refused until entries expire.

Replay protection relies on the server clock only through the floor above: a
clock moved backwards cannot resurrect a forgotten packet, but a clock moved
forwards makes knocks from clients with correct clocks stale until it is
fixed.

## 7. Client behaviour

A client:

1. Builds the payload with the current Unix time, the requested port and
   duration, and, optionally, its own public address as the bind address.
2. Seals it with a new ephemeral key to the server's static public key.
3. Sends the 128 bytes in one UDP datagram to the SPA port.
4. Connects to the protected port shortly after. There is no acknowledgement;
   a client MAY send a fresh knock (new ephemeral key) if the connection
   fails. Resending the same bytes is pointless: duplicates are rejected as
   replays.

The client's clock must be within `time_window` of the server's.

## 8. Client registry

One TOML file per client in the keys directory (default
`/etc/kapand/keys.d/`), e.g. `laptop.toml`:

```toml
name = "laptop"                 # optional; defaults to the file name without .toml
public_key = "base64..."        # 44-character base64 X25519 public key
allow = ["tcp/22", "udp/51820"] # ports this key may open; at least one
max_grant = "10m"               # optional per-client cap on grant length
```

The whole registry is rejected (and on reload the previous one kept) if any
file has unknown keys, a missing or invalid public key, a low-order public key,
an empty `allow` list, a duplicate public key or name across files, or a client
name with characters outside `A–Z a–z 0–9 - _ . @`. Files and the directory
must not be writable by group or others.

## 9. Security properties and limits

What the protocol provides:

- **Authentication.** Only holders of a registered client private key, or of
  the server's private key (limit 2), can make a packet that passes step 3.
  The `ss` DH authenticates the client's static key to the server; the `es`
  DH means only the holder of the server's private key can decrypt.
- **Confidentiality of the request.** As long as the server's private key
  stays secret, a passive observer learns neither which client sent a knock
  (the static key is encrypted) nor which port it asks for. The port is
  usually evident anyway from the connection that follows the knock.
- **Integrity.** Every byte of the packet is authenticated; any modification
  is rejected.
- **No oracle.** The server sends nothing in response to any packet, valid or
  not, so remote senders cannot learn which verification step failed.
  Verification time differs between steps (e.g. failure at step 1 versus step
  2), but with no response there is no packet for an attacker to time.
- **Replay resistance** within the limits described in §6.2.

Limits that users should understand:

1. **No forward secrecy against compromise of the server's static key.** Noise
   `X` is a one-way pattern; the only ephemeral key is the client's. Whoever
   later obtains the server's static private key can decrypt every recorded
   knock, learning which client key sent it, the requested port, duration and
   bind address, and the time. (They do not learn client private keys.)
2. **Key-compromise impersonation.** Whoever holds the server's static private
   key can forge knocks *to that server* that appear to come from any registered
   client, because the `ss` DH can be computed from either side. Protect the
   server key accordingly (owned by the `kapand` service user, mode 0400 or 0600: the daemon must read
   it and nobody else can). The surrounding files are root-owned:
   `/etc/kapand` is `root:kapand` 0750, the config and the `keys.d` files are
   `root:kapand` 0640; the daemon refuses `keys.d` files or a directory that
   are symbolic links, writable by group or others, or owned by anyone but
   root or the daemon's own user. Client private
   keys never touch the server, so a server compromise does not let the
   attacker impersonate clients to other servers that use different server
   keys.
3. **Compromise of a client key** lets the attacker knock as that client from
   anywhere, within that client's `allow` list, until its file is removed from
   the keys directory. SPA only hides the port; the protected service must
   still authenticate its users.
4. **Not indistinguishable from random.** The first 32 bytes are a raw
   Curve25519 public key, not Elligator-encoded, and its top bit is always
   zero. A determined observer can test whether those bytes are a valid curve
   point (about half of random strings are) and, together with the fixed
   128-byte UDP length, fingerprint kapand knocks with good confidence over
   several packets. The protocol hides *what* is requested, not *that* a
   knock was sent.
5. **Grants are per source address.** The port is opened for the source
   address of the datagram. If the client is behind NAT, every host sharing
   that public address can reach the port for the grant's lifetime.
6. **On-path redirection.** An attacker on the network path who can block the
   original datagram and resend the same bytes from an address they control
   obtains the grant for their address — the replay cache only stops the
   *second* copy, and the first copy to arrive wins. Embedding a bind address
   (and setting `require_bind_ip` on the server) defeats this, at the cost of
   the client having to know its public address. With a bind address, an
   observer who can inject but not drop packets can do no more than this: a
   copy sent from its own address fails step 8 without using up the replay
   entry, so the original still opens the port; a copy forged with the
   client's own source address only opens the same port for the same address
   earlier; and forged datagrams from the client's address (or /64) can use up
   that address's per-source knock budget in the kernel (limit 9). An on-path
   attacker who can drop packets can always simply drop knocks (denial of
   service).
7. **Clock dependence.** Freshness depends on the server clock. Moving it
   backwards cannot make a forgotten knock acceptable again (§6.2); moving it
   forwards, or far backwards, makes knocks from correctly synchronised
   clients fail until it is corrected.
8. **Replay across restarts.** The replay cache is not persisted. Knocks
   stamped at or before the second the daemon started are refused (§6.2), so a
   knock captured before a restart cannot be replayed after it.
9. **Denial of service.** Each datagram that reaches the daemon costs up to two
   X25519 operations (about 0.1 ms). The kernel passes at most
   `rate_limit_per_source` knocks per second (default 5, burst 10) from one
   IPv4 address or IPv6 /64, and at most `rate_limit` (default 500, burst
   1000) from all sources together, so a flood from one or a few sources
   cannot crowd out other clients. When the per-source table is full (16384
   sources seen in the last 10 seconds), new sources are still held to the
   global limit rather than dropped or passed unlimited. What remains: a flood
   with forged source addresses, each sending fewer than 5 packets a second,
   can fill the global budget. At the defaults that takes more than 500
   datagrams per second from at least 100 distinct addresses, about
   0.6 Mbit/s of 156-byte IPv4 datagrams; a legitimate knock then gets through
   with a probability of roughly 500 divided by the flood rate (10 % at
   5,000/s, about 6 Mbit/s), so clients must retry. Someone who knows a
   client's address can also forge datagrams from it to use up that address's
   per-source budget.
10. **One key per server.** Each server MUST have its own static key. Servers
    sharing a key accept each other's knocks, and because replay caches are
    per server, a passive observer of a knock to one can replay it to the
    others within the time window.
11. **No post-quantum protection.** Recorded knocks can be decrypted by anyone
    who can later solve X25519. An optional pre-shared key (Noise `Xpsk1`)
    would be a possible future mitigation; it is not implemented.
12. **The server key lives in the internet-facing process.** The daemon that
    parses knocks holds the server's private key, so remote code execution in
    the pre-authentication path would expose it. That path is the IP and UDP
    headers the kernel already validated plus 128 bytes of knock.
13. **No key rotation.** The server accepts knocks for exactly one static key;
    there is no period in which an old and a new key both work. If the server
    key may be compromised: generate a new key (`kapan init` with the old
    `server.key` moved away), distribute the new server public key to every
    client and update their profiles with it, and restart
    kapand. Until clients are updated, their knocks fail; keep a
    `static_allow` or trusted-interface path in place for the switch.

## Appendix A. Test vector

All values hex. The packet is checked byte for byte by
`TestInteropIndependentNoise` in `internal/spa`.

| Item | Value |
|------|-------|
| Client static private key | `11` repeated 32 times |
| Client static public key | `7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13` |
| Server static private key | `22` repeated 32 times |
| Server static public key | `0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20` |
| Client ephemeral private key | `33` repeated 32 times |
| Request | tcp/22, 300 s, timestamp 1800000000, bind address `2001:db8::42` |
| Payload (32 bytes) | `010106000016012c000000006b49d20020010db8000000000000000000000042` |

Expected 128-byte packet:

```
7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14
fbbd420f8cf9be04ebb4774c10626e613de36e3bca873328d343233bd7d70e38
267d19a51285f5de1d9113f3e58fda63640c7dc99817df52febe2b489c43f261
43ff8e12d35e458fedc803ab502acc4cfd1d64d09a45e5029f883bf16b1d1279
```

The first 32 bytes are the ephemeral public key.
