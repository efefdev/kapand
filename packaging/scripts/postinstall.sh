#!/bin/sh
set -e

# The service is never enabled or started here: `kapan start` does that, with its lock-out rollback.
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi
