# strongSwan XAuth OTP for IKEv1 IPsec VPNs

The `xauth-otp` strongSwan client plugin prompts Linux VPN users for a one-time
passcode after their IKEv1 XAuth username and password. It handles gateway
challenges such as FortiGate `XAUTH_PASSCODE` requests with an “Email Code” or
“SMS Token” prompt.

Use it with an existing strongSwan XAuth client connection on Debian 12 when
the gateway requires a second interactive code. The `ipsec-otp-connect` wrapper
shows the gateway prompt in the terminal and passes your response to charon.

## Features

- Reads stored XAuth credentials from `ipsec.secrets` and prompts for missing
  credentials.
- Handles `XAUTH_PASSCODE`, `XAUTH_CHALLENGE`, and `XAUTH_ANSWER`, returning
  the response in the attribute type requested by the gateway.
- Uses a local prompt file and FIFO to pass the response from the terminal to
  charon. The default response timeout is 90 seconds.

## Requirements

- Debian 12 (bookworm) with the distribution’s strongSwan 5.9.x packages
- `gcc`, `make`, and a `deb-src` line in your apt sources
- An IKEv1 connection using XAuth client authentication (`leftauth2=xauth`)

The bootstrap script expects an enabled APT source entry beginning with
`deb-src`. It fetches and configures the strongSwan source to prepare the build
headers. Build against the strongSwan version installed on the client.

## Install and connect

```bash
git clone https://github.com/mmgghh/strongswan-xauth-otp.git
cd strongswan-xauth-otp
./bootstrap-src.sh
make
make test
sudo ./install.sh
sudo ipsec-otp-connect corp-vpn
```

Replace `corp-vpn` with the connection name in your `/etc/ipsec.conf`. Enter the
one-time code when the terminal displays the gateway’s prompt.

The installer adds the plugin and wrapper, creates the FIFO through
`systemd-tmpfiles`, and restarts `strongswan-starter`. It backs up and disables
an existing `xauth-generic` configuration because the two plugins register the
same XAuth method. Existing `leftauth2=xauth` connections use that method.

Verify the plugin is loaded:

```bash
sudo ipsec listplugins | tr ' ' '\n' | grep xauth
```

## Configuration

`/etc/strongswan.d/charon/xauth-otp.conf`:

| Setting   | Default                  | Meaning                                 |
|-----------|--------------------------|-----------------------------------------|
| `load`    | `yes`                    | load the plugin                         |
| `timeout` | `90`                     | seconds to wait for the code            |
| `fifo`    | `/run/charon.otp-code`   | FIFO the code is read from              |
| `prompt`  | `/run/charon.otp-prompt` | where the gateway's prompt is published |

Raising `timeout` beyond the gateway's own XAuth timeout gains nothing — the
gateway will have abandoned the exchange first. While the plugin waits it
occupies one charon worker thread (of 16 by default).

Debian’s charon AppArmor profile permits the default `/run/charon.*` paths. If
you change them, review the client’s local AppArmor policy. The default FIFO is
root-owned with mode `0600`. The prompt file contains the gateway’s message.

## Tests

```bash
make test
```

The smoke test loads the built `.so` against the strongSwan libraries actually
installed in `/usr/lib/ipsec` to check ABI compatibility. It sends a
FortiGate-style `CPRQ(X_TYPE X_CODE X_MSG)` challenge and checks both the
passcode reply and the timeout path.

## Troubleshooting

```bash
journalctl -u strongswan-starter -f
```

| Symptom | Cause |
|---------|-------|
| `no XAuth password found` | the username/password stage; check `/etc/ipsec.secrets` |
| `xauth-otp: no passcode received within 90s` | nothing was written to the FIFO; check that `/run/charon.otp-prompt` appears during a connect |
| `unable to create ... Permission denied`, charon running as root | an AppArmor denial — keep the paths under `/run/charon.*` |
| plugin missing from `ipsec listplugins` | usually a version mismatch after a strongSwan upgrade; rebuild |
| Empty response to `XAUTH_PASSCODE` | Check that `xauth-otp` loaded and handles the connection’s XAuth method |

## After a strongSwan upgrade

The plugin is ABI-bound to the version it was compiled against, and
`install.sh` refuses to install silently across a version change:

```bash
./bootstrap-src.sh
make clean && make && make test
sudo ./install.sh
```

## Uninstall

```bash
sudo ./uninstall.sh
```

Removes the plugin, wrapper, config and tmpfiles rule, and restores the stock
`xauth-generic`.

## Contributing

Issues and pull requests are welcome — particularly reports from gateways other
than FortiGate, which may use `XAUTH_CHALLENGE` or `XAUTH_ANSWER` differently.
When reporting a failure, include the `parsed TRANSACTION request` and
`generating TRANSACTION response` lines from `journalctl -u strongswan-starter`,
with any secrets redacted.

Code follows strongSwan's own style (tabs, `METHOD()` macros, braces on their
own line) so that it stays easy to diff against the upstream plugin it derives
from.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).

`xauth_otp.c` and `xauth_otp_plugin.c` are derived from strongSwan's
`xauth_generic` plugin, Copyright (C) 2011 Tobias Brunner and secunet Security
Networks AG, licensed under the GNU General Public License version 2 or later.
This project is therefore GPL-2.0-or-later as well.

This is an independent project, not affiliated with or endorsed by the
strongSwan project, Fortinet, or any gateway vendor.
