#!/bin/sh
# Lock-out safety test under a real systemd: start, rollback, confirm and
# "reboot" (container restart: new network namespace, fresh /run).
# Needs Docker. Run from the repository root:
#
#   sh test/systemd/run.sh
set -eu

IMAGE=kapand-systemd-test
# Docker Hub mirrors avoid anonymous pull limits on shared CI runners.
GO_IMAGE=${GO_IMAGE:-mirror.gcr.io/library/golang:1.26}
BASE_IMAGE=${BASE_IMAGE:-mirror.gcr.io/library/ubuntu:24.04}
NAME=kapand-systemd-test-$$
root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   ok: %s\n' "$*"; }
fail() {
	printf '   FAIL: %s\n' "$*"
	docker exec "$NAME" sh -c 'systemctl status kapand --no-pager -n 15; journalctl -u kapand -u kapand-rollback --no-pager -n 30' 2>/dev/null || true
	exit 1
}
cleanup() {
	docker rm -f "$NAME" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

in_c()    { docker exec "$NAME" "$@"; }
active()  { [ "$(in_c systemctl is-active kapand 2>/dev/null || true)" = active ]; }
enabled() { [ "$(in_c systemctl is-enabled kapand 2>/dev/null || true)" = enabled ]; }
table()   { in_c nft list table inet kapand >/dev/null 2>&1; }
armed()   { [ "$(in_c systemctl is-active kapand-rollback.timer 2>/dev/null || true)" = active ]; }
booted()  {
	for _ in $(seq 1 60); do
		case "$(in_c systemctl is-system-running 2>/dev/null || true)" in running|degraded) return 0 ;; esac
		sleep 0.5
	done
	return 1
}
reboot()  { docker restart -t 20 "$NAME" >/dev/null; booted || fail "container did not boot"; sleep 2; }

say "building binaries and the systemd image"
docker run --rm -v "$root":/src -v "$work":/out -v kapand-gomod:/go/pkg/mod \
	-v kapand-gocache:/root/.cache/go-build -w /src -e CGO_ENABLED=0 "$GO_IMAGE" \
	go build -trimpath -buildvcs=false -o /out/ ./cmd/kapand ./cmd/kapan ./test/e2e/listener
cat > "$work/Dockerfile" <<'EOF'
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
RUN apt-get -o Acquire::Retries=5 update -qq && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y -qq \
    systemd systemd-sysv nftables iproute2 && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
# Quiet on success; the end of the build log on failure.
if ! docker build --progress=plain --build-arg BASE_IMAGE="$BASE_IMAGE" -t "$IMAGE" -f "$work/Dockerfile" "$work" >"$work/build.log" 2>&1; then
	tail -n 60 "$work/build.log"
	fail "could not build the test image"
fi

say "booting"
docker run -d --name "$NAME" --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock \
	-v /sys/fs/cgroup:/sys/fs/cgroup:rw "$IMAGE" >/dev/null
booted || fail "systemd did not come up"
docker cp "$work" "$NAME":/root/bin
docker cp "$root/packaging" "$NAME":/root/packaging
in_c install -m 755 /root/bin/listener /usr/local/bin/listener
in_c sh /root/packaging/install.sh /root/bin/kapand /root/bin/kapan >/dev/null
in_c kapan init >/dev/null
in_c sh -c 'cat > /etc/kapand/config.toml <<EOF
[[protected]]
port = "tcp/2222"

[tarpit]
enabled = true

[[tarpit.trap]]
port = 2323
mode = "ssh"
EOF
chown root:kapand /etc/kapand/config.toml; chmod 640 /etc/kapand/config.toml'
ok "installed: $(in_c kapan version)"

say "start arms the rollback and does not enable the unit"
in_c kapan start -timeout 120s >/dev/null || fail "kapan start failed"
active  || fail "kapand is not active after start"
table   || fail "no firewall table after start"
armed   || fail "rollback timer is not armed"
enabled && fail "unit is enabled before confirm"
ok "active, table installed, timer armed, not enabled"

say "reboot before confirm: the host must come back without kapand"
reboot
active  && fail "kapand started at boot although it was never confirmed"
table   && fail "firewall table present after an unconfirmed reboot"
armed   && fail "rollback timer survived the reboot"
ok "kapand not running, no table: nobody is locked out"

say "no confirm within the timeout: rolled back"
in_c kapan start -timeout 10s >/dev/null || fail "kapan start failed"
table   || fail "no firewall table after start"
sleep 16
active  && fail "kapand still running after the rollback timeout"
table   && fail "firewall table still present after the rollback timeout"
enabled && fail "unit enabled after rollback"
ok "stopped, table deleted, not enabled"

say "confirm requires a running daemon"
if in_c kapan confirm >/dev/null 2>&1; then fail "confirm succeeded with kapand stopped"; fi
enabled && fail "confirm enabled a stopped unit"
ok "refused"

say "a failed start is undone at once"
in_c systemd-run --quiet --unit=busy-port --collect /usr/local/bin/listener 2323
sleep 1
if in_c kapan start -timeout 120s >/dev/null 2>&1; then fail "start reported success with the trap port busy"; fi
active  && fail "kapand active after a failed start"
table   && fail "firewall table left behind by a failed start"
armed   && fail "rollback timer left armed after the failed start was undone"
in_c systemctl stop busy-port
ok "no table, no timer, nothing running"

say "start, confirm, reboot: kapand comes back"
in_c kapan start -timeout 120s >/dev/null || fail "kapan start failed"
in_c kapan confirm >/dev/null || fail "kapan confirm failed"
enabled || fail "unit not enabled after confirm"
armed   && fail "rollback timer still armed after confirm"
reboot
for _ in $(seq 1 20); do active && break; sleep 0.5; done
active  || fail "kapand did not start at boot after confirm"
table   || fail "no firewall table after a confirmed reboot"
ok "active and protecting after boot"

say "watchdog and restart on failure"
pid=$(in_c systemctl show kapand -p MainPID --value)
in_c kill -STOP "$pid"
for _ in $(seq 1 90); do
	[ "$(in_c systemctl show kapand -p MainPID --value)" != "$pid" ] && active && break
	sleep 0.5
done
[ "$(in_c systemctl show kapand -p MainPID --value)" != "$pid" ] || fail "a hung daemon was not restarted by the watchdog"
table || fail "table missing after the watchdog restart"
ok "hung daemon replaced, table still installed"

say "remove"
in_c kapan remove >/dev/null || fail "kapan remove failed"
active  && fail "kapand active after remove"
table   && fail "table present after remove"
enabled && fail "unit enabled after remove"
ok "stopped, disabled, table deleted"

printf '\nALL SYSTEMD CHECKS PASSED\n'
