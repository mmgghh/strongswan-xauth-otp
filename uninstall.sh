#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Reverse install.sh: remove the plugin, re-enable stock xauth-generic.
set -euo pipefail

CONF_DIR=/etc/strongswan.d/charon

if [ "$(id -u)" != 0 ]; then
	echo "run as root: sudo $0" >&2
	exit 1
fi

rm -fv /usr/lib/ipsec/plugins/libstrongswan-xauth-otp.so
rm -fv /usr/local/sbin/ipsec-otp-connect
rm -fv "$CONF_DIR/xauth-otp.conf"
rm -fv /etc/tmpfiles.d/xauth-otp.conf
rm -f /run/charon.otp-code /run/charon.otp-prompt

# restore the most recent xauth-generic.conf backup, or write a stock one
backup=$(ls -1 "$CONF_DIR"/xauth-generic.conf.* 2>/dev/null | sort | tail -1 || true)
if [ -n "$backup" ]; then
	echo "restoring $backup -> $CONF_DIR/xauth-generic.conf"
	mv "$backup" "$CONF_DIR/xauth-generic.conf"
else
	cat > "$CONF_DIR/xauth-generic.conf" <<'EOF'
xauth-generic {
    load = yes
}
EOF
fi

systemctl restart strongswan-starter
echo "done; xauth plugins now:"
sleep 1
/usr/sbin/ipsec listplugins | grep -iE "xauth" | sed 's/^/    /'
