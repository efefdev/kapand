#!/bin/sh
# Builds the demo network inside a throwaway privileged container; demo.tape runs it. Never run it on a real machine.
# Needs kapand, kapan and listener (from test/e2e/listener) in PATH, plus iproute2, nftables and netcat-openbsd.
set -eu

S=203.0.113.10; C=203.0.113.50                 # server (this namespace) and the "client" namespace
cli() { ip netns exec cli "$@"; }
as() { h=/tmp/$1; shift; cli env HOME=$h XDG_CONFIG_HOME=$h/.config "$@"; }
# from <addr> <cmd...>: run a client command that leaves with <addr> as its source address
from() { a=$1; shift; cli ip route replace $S/32 dev veth-c src "$a"; "$@"; cli ip route del $S/32; }

ip netns add cli
ip link add veth-s type veth peer name veth-c
ip link set veth-c netns cli
ip addr add $S/24 dev veth-s; ip -6 addr add 2001:db8::10/64 dev veth-s nodad; ip link set veth-s up
cli ip addr add $C/24 dev veth-c; cli ip -6 addr add 2001:db8::50/64 dev veth-c nodad
for a in 198.51.100.23 198.51.100.77 192.0.2.44 192.0.2.9; do cli ip addr add $a/32 dev veth-c; done
for a in 2001:db8:1::23 2001:db8:2::7; do cli ip -6 addr add $a/128 dev veth-c nodad; done
cli ip link set veth-c up; cli ip link set lo up
ip route add 198.51.100.0/24 dev veth-s; ip route add 192.0.2.0/24 dev veth-s
ip -6 route add 2001:db8:1::/48 dev veth-s; ip -6 route add 2001:db8:2::/48 dev veth-s
echo "$S server" >> /etc/hosts
sleep 1

listener 22 &                                   # the service kapand will hide
useradd --system --no-create-home --shell /usr/sbin/nologin kapand
mkdir -p /etc/kapand
cat > /etc/kapand/config.toml <<'CFG'
[spa]
default_grant = "45s"

[[protected]]
port = "tcp/22"
name = "ssh"

[tarpit]
enabled = true
interval = "2s"

[[tarpit.trap]]
port = 2222
mode = "ssh"

[[tarpit.trap]]
port = 8080
mode = "http"

[[tarpit.trap]]
port = 3389
mode = "drip"
CFG
chmod 600 /etc/kapand/config.toml
SERVER_KEY=$(kapan init | sed -n 's/^Server public key: //p')

for who in me phone ci stranger; do as $who kapan keygen >/dev/null; done
pub() { as "$1" kapan keygen | sed -n 's/^Public key: //p'; }
kapan client add laptop "$(pub me)" -allow tcp/22 >/dev/null
kapan client add phone "$(pub phone)" -allow tcp/22 >/dev/null
kapan client add ci "$(pub ci)" -allow tcp/22 >/dev/null
for who in me phone ci stranger; do
	as $who kapan profile add server -host server -server-key "$SERVER_KEY" -open tcp/22 >/dev/null
done

mkdir -p /run/kapand && chown kapand:kapand /run/kapand && chmod 750 /run/kapand
setpriv --reuid kapand --regid kapand --clear-groups \
	--inh-caps +net_admin,+net_bind_service --ambient-caps +net_admin,+net_bind_service \
	--bounding-set -all,+net_admin,+net_bind_service \
	kapand >/dev/null 2>&1 &
while [ ! -S /run/kapand/kapand.sock ]; do sleep 0.1; done
sleep 1

# Other visitors: scanners stuck in the tarpit, a rejected knock, two long grants.
hold() { (sleep 3600 | cli nc "$@" >/dev/null 2>&1) & }
hold -s 198.51.100.77 $S 2222
hold -s 198.51.100.77 $S 8080
hold -s 192.0.2.9 $S 3389
hold -s 192.0.2.9 $S 2222
hold -6 -s 2001:db8:2::7 2001:db8::10 2222
hold -6 -s 2001:db8:1::23 2001:db8::10 8080
from 192.0.2.9 as stranger kapan knock server -no-wait >/dev/null 2>&1 || true
from 198.51.100.23 as phone kapan knock server -no-wait -for 10m >/dev/null
from 192.0.2.44 as ci kapan knock server -no-wait -for 5m >/dev/null
sleep 2

# Run just before the dashboard opens, so its event feed has something to show.
cat > /usr/local/bin/visitors <<VISITORS
#!/bin/sh
cli() { ip netns exec cli "\$@"; }
as() { h=/tmp/\$1; shift; cli env HOME=\$h XDG_CONFIG_HOME=\$h/.config "\$@"; }
sleep 1.5
(sleep 3600 | cli nc -s 198.51.100.77 $S 3389 >/dev/null 2>&1) &
sleep 1
cli ip route replace $S/32 dev veth-c src 192.0.2.9
as stranger kapan knock server -no-wait >/dev/null 2>&1
sleep 1.2
cli ip route replace $S/32 dev veth-c src 192.0.2.44
as ci kapan knock server -no-wait -for 5m >/dev/null 2>&1
cli ip route del $S/32
VISITORS
chmod +x /usr/local/bin/visitors
