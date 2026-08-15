# xauth-otp

A strongSwan client plugin that answers the interactive one-time code an IPsec
gateway asks for after the XAuth username and password — the second factor that
FortiGate sends as `XAUTH_PASSCODE` with a prompt like "Email Code" or "SMS
Token".

Stock strongSwan cannot do this, so enabling 2FA on such a gateway typically
locks Linux clients out entirely while the vendor's own client keeps working.
This plugin closes that gap without patching or replacing any distribution
package.

## The problem

When a gateway turns on OTP-based two-factor authentication over IKEv1 XAuth,
strongSwan negotiates the SA, receives the second challenge, and even logs it —
and then answers with nothing:

```
parsed TRANSACTION request 1268028135 [ HASH CPRQ(X_TYPE X_CODE X_MSG) ]
XAuth message: Email Code
generating TRANSACTION response 1268028135 [ HASH CP ]      <-- empty reply
...
peer did not initiate expected exchange, reestablishing IKE_SA
establishing connection 'example' failed
```

The cause is a single unhandled case in strongSwan's stock client plugin,
`src/libcharon/plugins/xauth_generic/xauth_generic.c`:

```c
case XAUTH_USER_NAME:      ...
case XAUTH_NEXT_PIN:       /* FALL */
case XAUTH_USER_PASSWORD:  ...   /* looked up in ipsec.secrets */
default: break;                  /* XAUTH_PASSCODE (X_CODE) lands here */
```

`xauth-generic` only knows credentials it can read from disk, so the passcode
attribute is skipped, the gateway receives a `CFG_REPLY` with no attributes and
abandons the exchange.

This is worth stating clearly, because the failure is usually misdiagnosed as a
protocol limitation: **IKEv1 XAuth is not the problem, and neither is the
crypto.** The exchange, including modern proposals such as
`AES_CBC_256/HMAC_SHA2_384_192/PRF_HMAC_SHA2_384/ECP_521`, works fine. What is
missing is a code path for `XAUTH_PASSCODE` and a way to get a value that only
exists at connect time into a daemon that has no terminal.

## What this does

`xauth-otp` is a drop-in replacement for `xauth-generic` on the client side:

- **Username and password** — unchanged, read from `ipsec.secrets` exactly as
  before. If no secret is stored, it prompts instead of failing.
- **`XAUTH_PASSCODE`, `XAUTH_CHALLENGE`, `XAUTH_ANSWER`** — publishes the
  gateway's prompt text to `/run/charon.otp-prompt`, blocks on the FIFO
  `/run/charon.otp-code` for up to 90 seconds, and replies using the same
  attribute type the gateway asked for.

`ipsec-otp-connect` is a small wrapper: it runs `ipsec up`, watches for the
prompt file, asks you on the terminal, and writes your answer to the FIFO.

```
$ sudo ipsec-otp-connect corp-vpn
connecting 'corp-vpn' ...
initiating Aggressive Mode IKE_SA corp-vpn[1] to vpn.example.com
...
XAuth message: Email Code

>>> Email Code: 824193

Security Associations (1 up, 0 connecting)
```

## Requirements

- Debian 12 (bookworm) or a derivative, with strongSwan 5.9.x from the
  distribution
- `gcc`, `make`, and a `deb-src` line in your apt sources
- An IKEv1 connection using XAuth client authentication (`leftauth2=xauth`)

No build-dependencies beyond a compiler are needed: the build fetches the
strongSwan source matching your installed packages purely for its headers.

Other distributions are not packaged here, but nothing in the plugin itself is
Debian-specific except the install script's paths and the AppArmor note below.

## Install

```bash
./bootstrap-src.sh     # fetch + configure strongSwan sources (headers only)
make
make test              # optional but recommended
sudo ./install.sh
```

`install.sh` installs the plugin into `/usr/lib/ipsec/plugins/`, the wrapper
into `/usr/local/sbin/`, writes `/etc/strongswan.d/charon/xauth-otp.conf` and a
`systemd-tmpfiles` rule for the FIFO, restarts strongSwan, and verifies that
charon actually loaded the plugin.

It also sets `load = no` for the stock `xauth-generic` plugin, keeping a
timestamped backup. That is deliberate: `xauth-otp` registers itself under the
XAuth method name `generic` as well as `otp`, so an existing `leftauth2=xauth`
in `/etc/ipsec.conf` keeps working with no configuration change. Disabling the
stock plugin keeps the choice between the two unambiguous.

Verify at any time with:

```bash
sudo ipsec listplugins | tr ' ' '\n' | grep xauth
```

## Usage

```bash
sudo ipsec-otp-connect <connection-name>
```

Or drive it yourself — while charon is waiting, the prompt and FIFO are just
files:

```bash
cat /run/charon.otp-prompt              # what the gateway is asking for
echo 824193 | sudo tee /run/charon.otp-code
```

That second form is what to use from a script, a desktop notification handler,
or anything else that can produce the code.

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

### Why the paths are named `/run/charon.*`

On Debian, charon runs under AppArmor
(`/etc/apparmor.d/usr.lib.ipsec.charon`), and its only write rule below `/run`
is `/run/charon.* rw`. Anything else — including a directory of its own — is
refused with `Permission denied` even though charon runs as root. Using names
the shipped policy already permits means this tool never has to weaken the
confinement of a network-facing daemon.

If you point `fifo` or `prompt` somewhere else, add a matching rule to
`/etc/apparmor.d/local/usr.lib.ipsec.charon`:

```
/run/my-otp-dir/ rw,
/run/my-otp-dir/** rw,
```

then `systemctl reload apparmor`.

## Security notes

- The FIFO is `0600 root:root` on tmpfs, recreated at boot by
  `/etc/tmpfiles.d/xauth-otp.conf`. Only root can supply a code, which is why
  the wrapper elevates via `sudo`.
- The code is wiped from memory once sent and is never written to disk. The
  prompt file holds only the gateway's message, not the code.
- A stale code left in the FIFO by an abandoned attempt is drained before each
  new wait, so an old value cannot be submitted by accident.
- The plugin does not relax any AppArmor rule, capability or privilege setting.

## Tests

```bash
make test
```

The smoke test loads the built `.so` against the strongSwan libraries actually
installed in `/usr/lib/ipsec` — so an ABI mismatch surfaces there rather than
inside charon — replays the exact `CPRQ(X_TYPE X_CODE X_MSG)` a FortiGate
sends, feeds a code through the FIFO from a helper process, and asserts the
reply carries it back as `X_CODE`. It also asserts that an unanswered prompt
ends in `FAILED` at the timeout instead of blocking a worker forever.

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
| gateway rejects a correct code | it may expect `XAUTH_ANSWER` rather than `XAUTH_PASSCODE`; the reply mirrors whatever the gateway requests, so compare against the `parsed TRANSACTION request` lines |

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
