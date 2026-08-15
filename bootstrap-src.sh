#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Fetch and configure the strongSwan sources matching the installed packages,
# so the out-of-tree plugin is compiled against the very same headers and
# config.h. Needs no root and no build-dependencies beyond gcc/make.
#
# Re-run this after a strongSwan upgrade, then `make clean && make` and
# reinstall the plugin.
set -euo pipefail

CACHE="${CACHE:-$HOME/.cache/xauth-otp}"

installed=$(dpkg-query -W -f='${Version}' libstrongswan)
upstream=${installed%%-*}
src="$CACHE/strongswan-$upstream"

echo "installed strongSwan: $installed (upstream $upstream)"

if [ -f "$src/config.h" ]; then
	echo "sources already prepared: $src"
	exit 0
fi

if ! grep -rqs '^deb-src' /etc/apt/sources.list /etc/apt/sources.list.d/; then
	echo "no deb-src line in your apt sources; enable one for bookworm first" >&2
	exit 1
fi

mkdir -p "$CACHE"
cd "$CACHE"
apt-get source strongswan

cd "$src"
# We only need config.h and the header tree, so the minimal feature set is
# enough: the HAVE_* platform probes that matter here do not depend on which
# plugins are enabled.
./configure --disable-defaults --enable-ikev1 --enable-xauth-generic >/dev/null

echo "prepared: $src"
echo "now run: make SS_SRC=$src"
