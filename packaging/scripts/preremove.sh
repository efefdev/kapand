#!/bin/sh
set -e

# On removal only (deb: remove, rpm: 0), not upgrade: stop and disable the service; /etc/kapand and the kapand user stay.
case "$1" in
remove | 0)
	if [ -d /run/systemd/system ]; then
		systemctl disable --now kapand >/dev/null 2>&1 || true
	fi
	;;
esac
