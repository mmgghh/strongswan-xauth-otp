#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Install the xauth-otp plugin and the ipsec-otp-connect wrapper.
# Everything it touches is listed by uninstall.sh, which reverses it.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PLUGIN="$HERE/libstrongswan-xauth-otp.so"
PLUGIN_DIR=/usr/lib/ipsec/plugins
CONF_DIR=/etc/strongswan.d/charon
STAMP=$(date +%Y%m%d%H%M%S)

if [ "$(id -u)" != 0 ]; then
	echo "run as root: sudo $0" >&2
	exit 1
fi
if [ ! -f "$PLUGIN" ]; then
	echo "$PLUGIN not built yet - run 'make' first" >&2
	exit 1
fi

# The plugin is compiled against a specific strongSwan version's headers and
# is only ABI-compatible with that version. 'make' records which one.
built_for=$(cat "$HERE/.built-for" 2>/dev/null || echo unknown)
installed=$(dpkg-query -W -f='${Version}' libstrongswan)
if [ "${installed%%-*}" != "$built_for" ]; then
	echo "WARNING: plugin was built for strongSwan $built_for but $installed" \
	     "is installed." >&2
	echo "         re-run ./bootstrap-src.sh && make clean && make" >&2
	read -r -p "install anyway? [y/N] " yn
	[ "$yn" = y ] || exit 1
fi

echo "installing plugin -> $PLUGIN_DIR/"
install -m 0644 "$PLUGIN" "$PLUGIN_DIR/libstrongswan-xauth-otp.so"

echo "installing wrapper -> /usr/local/sbin/ipsec-otp-connect"
install -m 0755 "$HERE/ipsec-otp-connect" /usr/local/sbin/ipsec-otp-connect

echo "writing $CONF_DIR/xauth-otp.conf"
cat > "$CONF_DIR/xauth-otp.conf" <<'EOF'
xauth-otp {

    # Whether to load the plugin.
    load = yes

    # Seconds to wait for the one-time code to be written to the FIFO.
    timeout = 90

    # FIFO the code is read from, and the file the gateway's prompt is
    # published to. Both are created on demand, root-owned.
    #
    # Keep these under /run/charon.*: Debian's AppArmor profile for charon
    # (/etc/apparmor.d/usr.lib.ipsec.charon) allows "/run/charon.* rw" and
    # nothing else below /run, so any other location needs a policy change.
    # fifo = /run/charon.otp-code
    # prompt = /run/charon.otp-prompt

}
EOF

# /run is tmpfs, so let systemd recreate the FIFO on every boot. The plugin can
# create it itself, but having systemd (unconfined) own it keeps the AppArmor
# policy out of the picture entirely.
echo "writing /etc/tmpfiles.d/xauth-otp.conf"
cat > /etc/tmpfiles.d/xauth-otp.conf <<'EOF'
# FIFO the xauth-otp charon plugin reads one-time codes from
p /run/charon.otp-code 0600 root root -
EOF
systemd-tmpfiles --create /etc/tmpfiles.d/xauth-otp.conf

# xauth-otp registers itself under the method name "generic" as well, so the
# stock plugin has to step aside for the choice to be deterministic.
if [ -f "$CONF_DIR/xauth-generic.conf" ] &&
   ! grep -q "Superseded by the xauth-otp plugin" "$CONF_DIR/xauth-generic.conf"
then
	echo "disabling stock xauth-generic (backup: xauth-generic.conf.$STAMP)"
	cp -a "$CONF_DIR/xauth-generic.conf" "$CONF_DIR/xauth-generic.conf.$STAMP"
	cat > "$CONF_DIR/xauth-generic.conf" <<'EOF'
xauth-generic {

    # Superseded by the xauth-otp plugin, which handles the same
    # username/password flow plus interactive one-time passcodes.
    load = no

}
EOF
fi

# An earlier attempt left a second file redefining the xauth-generic section
# with a non-existent 'interactive' option; it would fight with the above.
if [ -f "$CONF_DIR/xauth-interactive.conf" ]; then
	echo "retiring stray $CONF_DIR/xauth-interactive.conf (kept as .$STAMP.bak)"
	mv "$CONF_DIR/xauth-interactive.conf" \
	   "$CONF_DIR/xauth-interactive.conf.$STAMP.bak"
fi

echo "restarting strongswan-starter"
systemctl restart strongswan-starter

# charon needs a moment before its stroke socket answers; asking too early
# looks exactly like a failed load, so poll instead of sleeping once.
echo -n "waiting for charon "
loaded=""
for _ in $(seq 1 30); do
	if plugins=$(/usr/sbin/ipsec listplugins 2>/dev/null) && [ -n "$plugins" ]
	then
		loaded=$plugins
		break
	fi
	echo -n "."
	sleep 1
done
echo

if [ -z "$loaded" ]; then
	echo "PROBLEM: charon did not come up at all. Check:" >&2
	echo "    systemctl status strongswan-starter" >&2
	echo "    journalctl -u strongswan-starter -n 40 --no-pager" >&2
	exit 1
fi
if printf '%s\n' "$loaded" | grep -q "xauth-otp"; then
	echo "OK: charon loaded the plugin:"
	printf '%s\n' "$loaded" | tr ' ' '\n' | grep -i "xauth" | sed 's/^/    /'
else
	echo "PROBLEM: charon is up but did not load xauth-otp. Check:" >&2
	echo "    journalctl -u strongswan-starter -n 200 --no-pager | grep -i plugin" >&2
	exit 1
fi

echo
echo "connect with:  sudo ipsec-otp-connect <connection>"
