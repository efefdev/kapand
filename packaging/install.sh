#!/bin/sh
# Installs prebuilt kapand and kapan binaries and the unit; does not enable or start it (`kapan start` does).
#
#   sudo packaging/install.sh [kapand-binary [kapan-binary]]    defaults to ./bin
#   sudo packaging/install.sh --uninstall
#
# Safe to re-run.
set -eu

PREFIX_BIN=/usr/local/bin
UNIT_DIR=/etc/systemd/system
CONF_DIR=/etc/kapand
SVC_USER=kapand

say()  { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<'EOF'
usage: install.sh [kapand-binary [kapan-binary]]
       install.sh --uninstall

Without arguments the binaries are taken from ./bin/ (as built by `make build`).
EOF
}

script_dir=$(cd "$(dirname "$0")" && pwd)

uninstall=0
case "${1:-}" in
-h | --help) usage; exit 0 ;;
--uninstall)
	[ $# -eq 1 ] || { usage >&2; exit 2; }
	uninstall=1
	;;
-*) usage >&2; exit 2 ;;
esac
[ "$uninstall" -eq 1 ] || [ $# -le 2 ] || { usage >&2; exit 2; }

[ "$(uname -s)" = Linux ] || die "kapand runs on Linux only."
[ "$(id -u)" -eq 0 ] || die "run this as root (try sudo)."

if [ "$uninstall" -eq 1 ]; then
	if [ -x "$PREFIX_BIN/kapan" ]; then
		say "Running 'kapan remove' (stops kapand and deletes its firewall table) ..."
		"$PREFIX_BIN/kapan" remove ||
			die "'kapan remove' failed; nothing else was removed. Fix that first, or stop kapand and delete the nftables table by hand (nft delete table inet kapand)."
	else
		warn "$PREFIX_BIN/kapan not found, so its firewall table (if any) is not removed. Check with: nft list tables"
		if command -v systemctl >/dev/null 2>&1; then
			systemctl disable --now kapand >/dev/null 2>&1 || true
		fi
	fi
	rm -f "$UNIT_DIR/kapand.service" "$PREFIX_BIN/kapand" "$PREFIX_BIN/kapan"
	if command -v systemctl >/dev/null 2>&1; then
		systemctl daemon-reload || warn "systemctl daemon-reload failed"
	fi
	say "Removed the unit and the binaries."
	say "Left in place: $CONF_DIR (config and keys) and the '$SVC_USER' user and group."
	say "Delete them yourself if you want them gone."
	exit 0
fi

if [ ! -d /run/systemd/system ] || ! command -v systemctl >/dev/null 2>&1; then
	die "systemd is not running here. kapand's service unit and its safety rollback timer need systemd."
fi
command -v systemd-run >/dev/null 2>&1 ||
	die "systemd-run not found. 'kapan start' uses it for the lock-out rollback timer."

# The nft tool is optional; the kernel must support nf_tables.
have_nft_kernel=0
if [ -d /sys/module/nf_tables ]; then
	have_nft_kernel=1
elif command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
	have_nft_kernel=1
elif command -v modprobe >/dev/null 2>&1 && modprobe -n nf_tables >/dev/null 2>&1; then
	have_nft_kernel=1 # the module exists and loads on demand
fi
[ "$have_nft_kernel" -eq 1 ] ||
	die "this kernel has no nf_tables support (kapand does not work with legacy iptables only)."
command -v nft >/dev/null 2>&1 ||
	warn "the 'nft' tool is not installed. kapand does not need it, but you will want it to inspect the rules (apt install nftables)."

if [ $# -ge 1 ]; then
	kapand_bin=$1
	kapan_bin=${2:-$(dirname "$1")/kapan}
elif [ -f ./bin/kapand ]; then
	kapand_bin=./bin/kapand
	kapan_bin=./bin/kapan
elif [ -f "$script_dir/../bin/kapand" ]; then
	kapand_bin=$script_dir/../bin/kapand
	kapan_bin=$script_dir/../bin/kapan
else
	die "no binaries found. Build them first (make build) or pass their paths: install.sh /path/to/kapand /path/to/kapan"
fi

unit_src=$script_dir/kapand.service
[ -f "$unit_src" ] || die "$unit_src not found."

for f in "$kapand_bin" "$kapan_bin"; do
	[ -f "$f" ] || die "$f does not exist."
	magic=$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')
	[ "$magic" = 7f454c46 ] || die "$f is not a Linux (ELF) executable. Build it for linux, e.g. with make build."
done

nologin=/bin/false
for s in /usr/sbin/nologin /sbin/nologin; do
	[ -x "$s" ] && { nologin=$s; break; }
done

if id -u "$SVC_USER" >/dev/null 2>&1; then
	say "User '$SVC_USER' already exists."
elif command -v useradd >/dev/null 2>&1; then
	if ! getent group "$SVC_USER" >/dev/null 2>&1; then
		groupadd --system "$SVC_USER"
	fi
	useradd --system --gid "$SVC_USER" --no-create-home --shell "$nologin" "$SVC_USER"
	say "Created system user and group '$SVC_USER'."
elif command -v adduser >/dev/null 2>&1; then
	adduser --system --group --no-create-home --shell "$nologin" "$SVC_USER"
	say "Created system user and group '$SVC_USER'."
else
	die "neither useradd nor adduser found; create the '$SVC_USER' system user and group yourself."
fi

install -d -m 0755 "$PREFIX_BIN" "$UNIT_DIR"
install -m 0755 "$kapand_bin" "$PREFIX_BIN/kapand"
install -m 0755 "$kapan_bin" "$PREFIX_BIN/kapan"
install -m 0644 "$unit_src" "$UNIT_DIR/kapand.service"
systemctl daemon-reload
say "Installed $PREFIX_BIN/kapand, $PREFIX_BIN/kapan and $UNIT_DIR/kapand.service."

if systemctl is-active --quiet kapand; then
	say
	say "kapand is running the previous binary. To switch: sudo systemctl restart kapand"
fi

cat <<EOF

kapand is installed but not enabled or started.

Next, run:

    sudo kapan init

and follow the Quick start in the README (docs: https://github.com/efefdev/kapand).
Read "Before you start: do not lock yourself out" before running 'kapan start'.
To remove everything this script installed: sudo $0 --uninstall
EOF
