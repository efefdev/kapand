#!/bin/sh
# End-to-end test: real kapand and nftables between two network namespaces.
# Server is the local namespace (10.99.0.1, fd99::1), client is "cli" (10.99.0.2, fd99::2).
# Never run this outside a container or throwaway VM. From the repository root:
#
#   docker run --rm --privileged -v "$PWD":/src -v kapand-gomod:/go/pkg/mod \
#     -v kapand-gocache:/root/.cache/go-build -w /src golang:1.26 sh test/e2e/run.sh
set -eu

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   ok: %s\n' "$*"; }
fail() { printf '   FAIL: %s\n' "$*"; nft list set inet kapand allow4 2>/dev/null; nft list counter inet kapand dropped 2>/dev/null; ss -ltn 2>/dev/null | head; [ -f /tmp/kapand.log ] && tail -n 12 /tmp/kapand.log; exit 1; }

say "installing test tools"
apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 iputils-ping nftables netcat-openbsd >/dev/null 2>&1

say "building"
go build -o /usr/local/bin/ ./cmd/kapand ./cmd/kapan ./test/e2e/listener ./test/e2e/flood

S4=10.99.0.1; C4=10.99.0.2; S6=fd99::1; C6=fd99::2
cli() { ip netns exec cli "$@"; }
# can <addr> <port>: can the client open a new TCP connection?
can() { cli nc -z -w 2 "$1" "$2" >/dev/null 2>&1; }

say "network: veth pair into namespace cli"
ip netns add cli
ip link add veth-s type veth peer name veth-c
ip link set veth-c netns cli
ip addr add $S4/24 dev veth-s; ip -6 addr add $S6/64 dev veth-s nodad; ip link set veth-s up
cli ip addr add $C4/24 dev veth-c; cli ip -6 addr add $C6/64 dev veth-c nodad
cli ip link set veth-c up; cli ip link set lo up
sleep 1
cli ping -c1 -W2 $S4 >/dev/null || fail "no IPv4 connectivity between namespaces"
cli ping -6 -c1 -W2 $S6 >/dev/null || fail "no IPv6 connectivity between namespaces"

say "services: 2222 (to be protected), 8000 (never protected)"
listener 2222 8000 &
sleep 0.5
can $S4 2222 || fail "service on 2222 not reachable before kapand"
ok "2222 reachable before kapand starts"

say "published port: DNAT 9090 to a container namespace (what docker run -p does)"
ip netns add ctr
ip link add veth-k type veth peer name veth-ctr
ip link set veth-ctr netns ctr
ip addr add 172.31.99.1/24 dev veth-k; ip link set veth-k up
ip netns exec ctr ip addr add 172.31.99.2/24 dev veth-ctr
ip netns exec ctr ip link set veth-ctr up; ip netns exec ctr ip link set lo up
ip netns exec ctr ip route add default via 172.31.99.1
sysctl -qw net.ipv4.ip_forward=1
# A host firewall may drop forwarded traffic by default (Docker sets the FORWARD policy to drop).
if command -v iptables >/dev/null 2>&1; then
	iptables -I FORWARD -i veth-s -o veth-k -j ACCEPT
	iptables -I FORWARD -i veth-k -o veth-s -j ACCEPT
fi
# No masquerade: the container's default route is the server, so replies come back through conntrack.
nft -f - <<'EOF2'
table ip e2e_nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 9090 counter dnat to 172.31.99.2:8081
	}
}
EOF2
ip netns exec ctr listener 8081 &
sleep 0.5
dnat_pkts() { nft list chain ip e2e_nat prerouting | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'; }
can $S4 9090 || fail "DNAT to the container does not work before kapand"
[ "$(dnat_pkts)" -gt 0 ] || fail "DNAT rule did not count the connection"
if ss -ltn | grep -q ':9090 '; then fail "something on the host listens on 9090"; fi
ok "9090 reaches the container through DNAT before kapand starts"

say "kapan init (with the kapand service user, as install.sh would create it)"
useradd --system --no-create-home --shell /usr/sbin/nologin kapand
mkdir -p /etc/kapand
cat > /etc/kapand/config.toml <<'EOF'
[spa]
default_grant = "3s"

[[protected]]
port = "tcp/2222"
name = "test"

[[protected]]
port = "tcp/9090"
name = "published"

[tarpit]
enabled = true
interval = "1s"

[[tarpit.trap]]
port = 2323
mode = "ssh"
EOF
chmod 600 /etc/kapand/config.toml
kapan init > /tmp/init.out
SERVER_KEY=$(sed -n 's/^Server public key: //p' /tmp/init.out)
[ -n "$SERVER_KEY" ] || fail "init printed no server key"
ok "server key $SERVER_KEY"

say "client keys and profiles"
CLIENT_KEY=$(cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan keygen | sed -n 's/^Public key: //p')
[ -n "$CLIENT_KEY" ] || fail "keygen printed no public key"
kapan client add alice "$CLIENT_KEY" -allow tcp/2222,tcp/9090 | sed 's/^/   /'
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan profile add v4 -host $S4 -server-key "$SERVER_KEY" -open tcp/2222 >/dev/null
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan profile add v6 -host $S6 -server-key "$SERVER_KEY" -open tcp/2222 >/dev/null
cli env HOME=/tmp/mallory XDG_CONFIG_HOME=/tmp/mallory/.config kapan keygen >/dev/null
cli env HOME=/tmp/mallory XDG_CONFIG_HOME=/tmp/mallory/.config kapan profile add v4 -host $S4 -server-key "$SERVER_KEY" -open tcp/2222 >/dev/null
kapan doctor | sed 's/^/   /' || true

say "file ownership: the service user can read what it needs and change nothing"
perm() { stat -c '%U:%G %a' "$1"; }
[ "$(perm /etc/kapand)" = "root:kapand 750" ] || fail "/etc/kapand is $(perm /etc/kapand)"
[ "$(perm /etc/kapand/config.toml)" = "root:kapand 640" ] || fail "config.toml is $(perm /etc/kapand/config.toml)"
[ "$(perm /etc/kapand/keys.d)" = "root:kapand 750" ] || fail "keys.d is $(perm /etc/kapand/keys.d)"
[ "$(perm /etc/kapand/keys.d/alice.toml)" = "root:kapand 640" ] || fail "alice.toml is $(perm /etc/kapand/keys.d/alice.toml)"
[ "$(perm /etc/kapand/server.key)" = "kapand:kapand 400" ] || fail "server.key is $(perm /etc/kapand/server.key)"
ok "root:kapand 750/640, server.key kapand 400"

say "start kapand"
# Mirrors the unit file: unprivileged user, two capabilities, owned runtime directory.
mkdir -p /run/kapand && chown kapand:kapand /run/kapand && chmod 750 /run/kapand
setpriv --reuid kapand --regid kapand --clear-groups \
	--inh-caps +net_admin,+net_bind_service --ambient-caps +net_admin,+net_bind_service \
	--bounding-set -all,+net_admin,+net_bind_service \
	kapand -log-level debug > /tmp/kapand.log 2>&1 &
KAPAND=$!
for i in $(seq 1 50); do [ -S /run/kapand/kapand.sock ] && break; sleep 0.1; done
[ -S /run/kapand/kapand.sock ] || fail "kapand did not come up"
nft list table inet kapand | sed 's/^/   /'

say "closed by default"
can $S4 2222 && fail "protected port reachable without a knock (IPv4)"
ok "IPv4 2222 closed"
can $S6 2222 && fail "protected port reachable without a knock (IPv6)"
ok "IPv6 2222 closed"
can $S4 8000 || fail "unprotected port 8000 was blocked"
ok "unprotected 8000 still open"
cli ping -c1 -W2 $S4 >/dev/null || fail "ping broken"
cli ping -6 -c1 -W2 $S6 >/dev/null || fail "ping6 broken (neighbour discovery?)"
ok "ICMP and ICMPv6 unaffected"

say "the knock port gives nothing away"
# A closed UDP port answers with ICMP unreachable; silence means the packet was dropped.
if cli sh -c 'printf x | nc -u -w 2 '$S4' 62201' 2>&1 | grep -qi refused; then fail "SPA port answered with ICMP"; fi
ok "garbage to udp/62201 is silently dropped"

say "an unenrolled key cannot open the port"
if cli env HOME=/tmp/mallory XDG_CONFIG_HOME=/tmp/mallory/.config kapan knock v4 >/tmp/mallory.out 2>&1; then fail "unenrolled key was accepted"; fi
can $S4 2222 && fail "port open after a knock from an unenrolled key"
ok "rejected"

say "a valid knock opens the port for the knocker only, and only for a while"
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan knock v4 | sed 's/^/   /'
can $S4 2222 || fail "port not open after a valid knock"
ok "IPv4 2222 open for $C4"
can $S6 2222 && fail "an IPv4 grant opened the port over IPv6"
ok "still closed for other addresses (IPv6 side)"
kapan status -json > /tmp/status.json
grep -q '"client": "alice"' /tmp/status.json || fail "status does not show alice's grant"
ok "status lists the grant with the client name"
cli sh -c "sleep 8 | nc $S4 2222" & HELD=$!
sleep 0.5
sleep 4.5
can $S4 2222 && fail "port still open for new connections after the grant expired"
ok "closed again after 3s"
kill -0 $HELD 2>/dev/null || fail "the established connection was cut when the grant expired"
ok "connection opened during the grant survived the expiry"

say "a knock gets through a flood of forged junk"
# 1000/s from one forged source and 1000/s spread over eight more: 2000 datagrams/s of 128-byte junk, far above the global burst.
cli flood -dst $S4 -pps 1000 -for 12s -src 10.99.0.66 > /tmp/flood1.out 2>&1 &
F1=$!
cli flood -dst $S4 -pps 1000 -for 12s -src 10.99.0.70,10.99.0.71,10.99.0.72,10.99.0.73,10.99.0.74,10.99.0.75,10.99.0.76,10.99.0.77 > /tmp/flood2.out 2>&1 &
F2=$!
sleep 2
nft list set inet kapand knock4 | grep -q 10.99.0.66 || fail "the flood did not reach the per-source meter"
R0=$(kapan status -json | sed -n 's/.*"spa_received": \([0-9]*\).*/\1/p')
T0=$(date +%s%N)
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan knock v4 | sed 's/^/   /' || fail "knock during the flood did not open the port"
T1=$(date +%s%N)
can $S4 2222 || fail "port not open after a knock during the flood"
ok "port opened $(( (T1 - T0) / 1000000 )) ms after the knock, during the flood"
sleep 3
R1=$(kapan status -json | sed -n 's/.*"spa_received": \([0-9]*\).*/\1/p')
wait $F1 $F2
sed 's/^/   /' /tmp/flood1.out /tmp/flood2.out
ok "the daemon received $((R1 - R0)) datagrams in about 3 s of flood (9 sources, 5/s each after their burst)"
sleep 4

say "IPv6 knock"
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan knock v6 | sed 's/^/   /'
can $S6 2222 || fail "port not open after an IPv6 knock"
ok "IPv6 2222 open for $C6"

say "a published (DNAT) port is hidden before NAT and opens with a knock"
nft list table inet kapand | grep -n 'fib daddr\|9090' | sed 's/^/   /' || true
N0=$(dnat_pkts)
can $S4 9090 && fail "published port 9090 reachable without a knock"
[ "$(dnat_pkts)" = "$N0" ] || fail "a connection to 9090 got past kapand to the DNAT rule without a knock"
ok "9090 closed without a knock, DNAT rule never reached"
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan knock v4 -open tcp/9090 | sed 's/^/   /'
can $S4 9090 || fail "published port 9090 not open after a knock"
[ "$(dnat_pkts)" -gt "$N0" ] || fail "9090 opened but the DNAT rule did not count it"
ok "9090 open after a knock, connection went through DNAT to the container"
can $S4 2222 && fail "a grant for 9090 opened 2222"
ok "grant for 9090 does not open 2222"
sleep 4.5
can $S4 9090 && fail "published port 9090 still open after the grant expired"
ok "9090 closed again after 3s"
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan knock v4 >/dev/null
can $S4 2222 || fail "2222 not open after its own grant"
can $S4 9090 && fail "a grant for 2222 opened 9090"
ok "grant for 2222 does not open 9090"
sleep 4.5

say "the table comes back if something else deletes it"
nft flush ruleset
sleep 5
nft list table inet kapand >/dev/null 2>&1 || fail "kapand did not reinstall its table after flush ruleset"
can $S4 2222 && fail "protected port open after the table was restored"
grep -q 'has been reinstalled' /tmp/kapand.log || fail "restoring the table was not logged"
ok "reinstalled within 5s, 2222 closed again, logged"

say "a dormant table is noticed and replaced, and live grants keep their owner"
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan knock v4 -for 60s >/dev/null || fail "knock before the dormant test"
nft add table inet kapand '{ flags dormant; }'
sleep 5
nft list table inet kapand | head -3 | grep -q dormant && fail "kapand left its table dormant"
grep -c 'has been reinstalled' /tmp/kapand.log | grep -q 2 || fail "restoring the dormant table was not logged"
can $S4 2222 || fail "a live grant was lost when the dormant table was replaced"
kapan status -json | grep -q '"client": "alice"' || fail "status lost the grant's owner after the restore"
ok "replaced within 5s, the grant and its owner survived"

say "revoke"
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan knock v4 -for 60s >/dev/null
can $S4 2222 || fail "port not open after knock (-for 60s)"
kapan revoke $C4 tcp/2222 | sed 's/^/   /'
can $S4 2222 && fail "port still open after revoke"
ok "revoked grant closes the port"
if kapan revoke $C4 tcp/2222 >/dev/null 2>&1; then fail "revoking a grant that does not exist reported success"; fi
ok "revoking a grant that does not exist is an error"

say "wrong port: a key cannot open a port it is not allowed"
if cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan knock v4 -open tcp/8000 -no-wait >/dev/null 2>&1; then :; fi
grep -q 'not protected\|not permitted\|ErrNot' /tmp/kapand.log || grep -q 'knock rejected' /tmp/kapand.log || fail "no rejection logged for a disallowed port"
ok "refused and logged"

say "reload picks up a new key without a restart"
MKEY=$(cli env HOME=/tmp/mallory XDG_CONFIG_HOME=/tmp/mallory/.config kapan keygen | sed -n 's/^Public key: //p')
kapan client add mallory "$MKEY" -allow tcp/2222 | sed 's/^/   /'
cli env HOME=/tmp/mallory XDG_CONFIG_HOME=/tmp/mallory/.config kapan knock v4 >/dev/null || fail "newly enrolled key was not accepted after reload"
ok "new key works"
kapan client remove mallory | sed 's/^/   /'

say "tarpit"
cli sh -c "timeout 5 nc $S4 2323 > /tmp/tarpit.out 2>/dev/null" || true
[ -s /tmp/tarpit.out ] || fail "tarpit sent nothing in 5s"
head -c 4 /tmp/tarpit.out | grep -q '^SSH-' && fail "tarpit sent a real SSH banner"
ok "tarpit dripped $(wc -c < /tmp/tarpit.out) bytes in 5s, no SSH banner"

say "kapan status"
kapan status | sed 's/^/   /'
kapan status -json | grep -q '"tcp/2222": "test"' || fail "status -json lacks the protected port's name"
ok "status carries [[protected]] names"

say "reload refuses what only a restart could apply, and names the TOML key"
cp -p /etc/kapand/config.toml /tmp/config.bak
cat > /etc/kapand/config.toml <<'EOF'
[spa]
default_grant = "3s"

[[protected]]
port = "tcp/2222"
name = "test"

[[protected]]
port = "tcp/9090"
name = "published"

[[protected]]
port = "tcp/2323"
EOF
if kapan reload > /tmp/reload.out 2>&1; then fail "reload accepted protecting the running trap port 2323"; fi
grep -q 'tarpit.trap\[0\].port' /tmp/reload.out && grep -q restart /tmp/reload.out || { cat /tmp/reload.out; fail "reload error does not name the trap conflict and the restart"; }
ok "protecting a running trap port is refused: $(head -n 1 /tmp/reload.out)"
cp -p /tmp/config.bak /etc/kapand/config.toml
printf '[firewall]\ntrusted_interfaces = ["wg*"]\n' >> /etc/kapand/config.toml
if kapan reload > /tmp/reload.out 2>&1; then fail "reload accepted a wildcard interface"; fi
grep -q 'firewall.trusted_interfaces\[0\]' /tmp/reload.out || { cat /tmp/reload.out; fail "reload error does not name the TOML key"; }
ok "a wildcard interface is refused at load time with its TOML key"
kill -HUP $KAPAND
sleep 0.5
grep 'reload failed' /tmp/kapand.log | grep -q 'problem="firewall.trusted_interfaces\[0\]' || fail "SIGHUP reload problem not logged on its own line"
grep 'reload failed' /tmp/kapand.log | grep -q '\\n' && fail "reload failure logged with an escaped newline"
ok "SIGHUP reload failure logs one line per problem"
cp -p /tmp/config.bak /etc/kapand/config.toml
kapan reload >/dev/null || fail "reload of the original config failed"
can $S4 2323 || fail "trap 2323 stopped listening"
ok "original config reloaded"

say "a replayed knock is refused"
# Same packet twice: capture one knock off the wire, then send it again.
cli sh -c "timeout 3 nc -u -l 62999 > /tmp/captured.bin" &
sleep 0.3
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan profile add cap -host $C4 -spa-port 62999 -server-key "$SERVER_KEY" -open tcp/2222 >/dev/null
cli env HOME=/tmp/alice XDG_CONFIG_HOME=/tmp/alice/.config kapan knock cap -no-wait >/dev/null
wait $! 2>/dev/null || true
[ "$(wc -c < /tmp/captured.bin)" = 128 ] || fail "captured knock is $(wc -c < /tmp/captured.bin) bytes, want 128"
ok "a knock is exactly 128 bytes on the wire"
cli sh -c "nc -u -w 1 $S4 62201 < /tmp/captured.bin" || true
sleep 0.5
can $S4 2222 || fail "first use of the captured knock did not open the port"
sleep 4
cli sh -c "nc -u -w 1 $S4 62201 < /tmp/captured.bin" || true
sleep 0.5
can $S4 2222 && fail "a replayed knock opened the port"
grep -q 'replayed knock' /tmp/kapand.log || fail "the replay was not logged"
ok "second use of the same packet is refused and logged"

say "fail closed: daemon stops, the port stays closed"
kill -TERM $KAPAND; wait $KAPAND || fail "kapand exited non-zero on SIGTERM"
nft list table inet kapand >/dev/null 2>&1 || fail "table disappeared when the daemon stopped"
sleep 3.5 # let the last grants expire
can $S4 2222 && fail "port open while the daemon is down"
ok "table still in place, 2222 closed"
[ -e /run/kapand/kapand.sock ] && fail "control socket left behind"
ok "control socket removed"

say "kapan remove restores the host"
kapan remove | sed 's/^/   /'
nft list table inet kapand >/dev/null 2>&1 && fail "table still present after remove"
can $S4 2222 || fail "port not reachable after remove"
ok "table gone, 2222 reachable again"

printf '\nALL END-TO-END CHECKS PASSED\n'
