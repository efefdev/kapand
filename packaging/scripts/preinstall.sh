#!/bin/sh
set -e

if ! getent group kapand >/dev/null 2>&1; then
	groupadd --system kapand
fi

if ! id -u kapand >/dev/null 2>&1; then
	nologin=/bin/false
	for s in /usr/sbin/nologin /sbin/nologin; do
		[ -x "$s" ] && { nologin=$s; break; }
	done
	useradd --system --gid kapand --no-create-home --shell "$nologin" kapand
fi
