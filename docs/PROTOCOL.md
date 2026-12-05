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
port behaves like a closed UDP port to anyone without a registered key.

## 2. Keys

All keys are X25519 (RFC 7748) keys of 32 bytes.

- The **server** has one static key pair. Its public key is distributed to
  clients out of band.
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
second knock a replay (§6.2) and is rejected.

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

The test `TestInteropIndependentNoise` in `internal/spa` implements exactly
these steps with `golang.org/x/crypto` primitives and checks that the result is
byte-identical to the packet produced via `github.com/flynn/noise`.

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
| 6 | Replay: the 32-byte ephemeral key (bytes 0–31) must not be in the replay cache; it is then inserted (§6.2). | `ErrReplay` |
| 7 | The requested protocol/port is one of the server's protected ports. | `ErrNotProtected` |
| 8 | The requested protocol/port is in this client's `allow` list. | `ErrNotPermitted` |
| 9 | Bind address: if present it MUST equal the datagram's source address (v4-mapped sources are compared as IPv4). If absent and the server sets `require_bind_ip`, reject. | `ErrBindMismatch` / `ErrBindRequired` |
| 10 | Grant length is computed (§6.1) and the port is opened for the source address. | — |

From step 4 onwards the server knows which registered client sent the packet
and reports the client's name with any rejection, so operators can be alerted,
for example, to an authentic packet being replayed.

Step 2 only needs the server's own key. Anyone can therefore produce a packet
that passes step 2 using a key pair of their own; such packets stop at step 3.
Steps 1 and 2 cost the server two X25519 operations per datagram; the kernel
rate-limits datagrams delivered to the daemon (`rate_limit`, default 20/s).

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

- An identifier is inserted only after steps 1–5 have passed, i.e. only for
  authentic, fresh packets from registered clients. Outsiders cannot add
  entries.
- Each entry is kept for `2 × time_window + 5 s` from insertion. A packet with
  timestamp `T` is accepted only while `now ∈ [T − W, T + W]`, so it is first
  accepted no earlier than `T − W` and becomes stale after `T + W`; `2W` covers
  that interval and the 5 s absorbs the one-second timestamp granularity.
- If the time window is changed at runtime, retention only ever grows, and
  expiry is computed from each entry's insertion time, so entries recorded
  under the old window remain long enough for the new one.
- The cache holds at most 65536 unexpired entries. When it is full, new packets
  are rejected (fail closed) instead of evicting entries that may still be
  replayable. The kernel passes at most `rate_limit` knocks per second, and
  each accepted knock occupies a slot for `2 × time_window + 5 s`, so one
  registered key can fill the cache only if
  `rate_limit × (2 × time_window + 5 s) > 65536`. With the defaults (20/s,
  30 s) that is 1300 entries, 2 % of the capacity. The configuration validator
  enforces the bound: it rejects any `rate_limit` / `time_window` combination
  that violates it and names the largest acceptable `rate_limit`.
- The cache is in memory. A daemon restart forgets it, so a knock captured in
  the last `time_window` before a restart can be replayed once after the
  restart while its timestamp is still fresh. Keep `time_window` small.

Replay protection relies on the server clock. If the server clock can be set
backwards by more than the time window, previously seen packets can become
fresh again after their cache entries expired.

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

- **Authentication.** Only holders of a registered client private key can make
  a packet that passes step 3. The `ss` DH authenticates the client's static
  key to the server; the `es` DH means only the holder of the server's private
  key can decrypt.
- **Confidentiality of the request.** A passive observer learns neither which
  client sent a knock (the static key is encrypted) nor which port it asks for.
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
   `root:kapand` 0640. Client private
   keys never touch the server, so a server compromise does not let the
   attacker impersonate clients to other servers that use different server
   keys.
3. **Compromise of a client key** lets the attacker knock as that client from
   anywhere, within that client's `allow` list, until its file is removed from
   the keys directory. SPA only hides the port; the protected service must
   still authenticate its users.
4. **Not indistinguishable from random.** The first 32 bytes are a raw
   Curve25519 public key, not Elligator-encoded. A determined observer can test
   whether those bytes are a valid curve point (about half of random strings
   are) and, together with the fixed 128-byte UDP length, fingerprint kapand
   knocks with good confidence over several packets. The protocol hides *what*
   is requested, not *that* a knock was sent.
5. **Grants are per source address.** The port is opened for the source
   address of the datagram. If the client is behind NAT, every host sharing
   that public address can reach the port for the grant's lifetime.
6. **On-path redirection.** An attacker on the network path who can block the
   original datagram and resend the same bytes from an address they control
   obtains the grant for their address — the replay cache only stops the
   *second* copy, and the first copy to arrive wins. Embedding a bind address
   (and setting `require_bind_ip` on the server) defeats this, at the cost of
   the client having to know its public address. An on-path attacker can always
   simply drop knocks (denial of service).
7. **Clock dependence.** Freshness and replay protection depend on the server
   clock (§6.2). An attacker who can move the server clock can make old knocks
   fresh again.
8. **Replay window across restarts.** See §6.2: the replay cache is not
   persisted.
9. **Denial of service.** Each datagram that reaches the daemon costs two
   X25519 operations. The kernel rate limit bounds this work, but it also means
   a flood of junk can crowd out legitimate knocks while it lasts.
