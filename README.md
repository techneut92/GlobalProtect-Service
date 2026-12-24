# GlobalProtect Service

[![Release](https://img.shields.io/github/v/release/techneut92/GlobalProtect-Service?label=release&color=brightgreen)](https://github.com/techneut92/GlobalProtect-Service/releases/latest)
[![Copr build status](https://copr.fedorainfracloud.org/coprs/techneut92/globalprotect-openconnect-dw/package/globalprotect-openconnect-dw/status_image/last_build.png)](https://copr.fedorainfracloud.org/coprs/techneut92/globalprotect-openconnect-dw/package/globalprotect-openconnect-dw/)
[![License: GPL-3.0-only](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg)](./LICENSE)
[![Downloads](https://img.shields.io/github/downloads/techneut92/GlobalProtect-Service/total?label=downloads&color=blue)](https://github.com/techneut92/GlobalProtect-Service/releases)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-support-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/techneut92)

A GlobalProtect-compatible VPN client for Linux with **smart-card / PKCS#11
(YubiKey PIV) certificate authentication**, alongside SAML single sign-on and
username/password. This repository is the **command-line client** (`gpclient`),
the **privileged backend service** (`gpservice`, a D-Bus daemon), and the
`gpauth` SAML helper.

The VPN tunnel runs on this project's own engine,
[`native`](#tunnel-engine). It replaces
[OpenConnect](https://www.infradead.org/openconnect/), which is still included
but deprecated.

**Fully open source under the GPL-3.0.**

> **This repository is CLI + service only** — the command-line client
> (`gpclient`), the privileged D-Bus service (`gpservice`), and the `gpauth`
> SAML helper. It has **no GUI** and is **webkit-free**.
>
> The graphical desktop app, **GP Client**, is a separate side project at
> [github.com/techneut92/gp-client](https://github.com/techneut92/gp-client)
> (shipped as a Flatpak). This repository is the privileged backend it drives
> over D-Bus.
>
> **Want the GUI? Install GP Client first and launch it** — that's the easiest
> path. On first run it detects this backend and, if it's missing, walks you
> through installing it with a single prompt, so you don't need to set anything
> up here by hand. Reach for this repository directly only if you want the
> **command-line** client, or prefer to install the backend yourself first.

<p align="center">
  <img width="380" src="docs/screenshots/gp-client-frontend.png" alt="GP Client — the desktop app that drives this backend">
</p>
<p align="center"><em>GP Client (the desktop app) installs and drives this backend — this repository is the CLI + service it needs. Get it at <a href="https://github.com/techneut92/gp-client">github.com/techneut92/gp-client</a>.</em></p>

> **GlobalProtect** is a trademark of Palo Alto Networks. This is an independent,
> compatible client and is not affiliated with or endorsed by Palo Alto Networks.

## Contents

- [Quickstart](#quickstart)
- [Features](#features)
- [Install](#install)
- [Usage](#usage)
- [Building from source](#building-from-source)
- [Distribution roadmap](#distribution-roadmap)
- [License](#license)

## Quickstart

Install the backend service and CLI. On **Fedora**:

```bash
sudo dnf copr enable techneut92/globalprotect-openconnect-dw
sudo dnf install globalprotect-openconnect-dw
```

Re-running `dnf install` updates you to the latest release. See
[Install](#install) for other distros and the manual packages, and
[Usage](#usage) to connect.

Prefer a desktop app? **GP Client** — the graphical client — is developed
separately and ships as a Flatpak:
[github.com/techneut92/gp-client](https://github.com/techneut92/gp-client). It
drives this backend over D-Bus.

## Features

- **Smart-card / PKCS#11 auth** — YubiKey PIV (or any PKCS#11 token) client
  certificate for portal *and* gateway login.
- **SAML SSO** — via the system browser (`gpauth`), plus username/password.
- **Scriptable CLI** — `gpclient` connect/disconnect, fully scriptable.
- Multi-portal and direct-gateway connections.
- **One backend for both GP Client versions:** protocol 6 for GP Client 2.0
  and protocol 5 for GP Client 1.6.1, served side by side (see
  [Backend service](#backend-service-gpservice)).

> The desktop **GP Client** app (a separate Flatpak) layers an encrypted
> identity vault, keyring unlock (GNOME Keyring / KWallet / COSMIC), a system
> tray, and start-at-login on top of this backend.

## Install

The backend is distributed via **[GitHub Releases](https://github.com/techneut92/GlobalProtect-Service/releases)**
and distro repos as a **host package** — the privileged, **webkit-free** helper
that brings up the tunnel (`gpservice` + `gpclient` + `gpauth`). It needs root +
the TUN device, so it must be a host package (`.rpm`/`.deb`/`.pkg.tar.zst`/`.apk`).

> Looking for the desktop app? **GP Client** ships separately as a Flatpak —
> see [github.com/techneut92/gp-client](https://github.com/techneut92/gp-client).
> It talks to this backend over D-Bus.

### Fedora

Install (and auto-update) from COPR:

```bash
sudo dnf copr enable techneut92/globalprotect-openconnect-dw
sudo dnf install globalprotect-openconnect-dw
```

**Atomic** (Silverblue / Kinoite / Bazzite / Bluefin — no `dnf copr`): add the repo
file, layer it, and reboot:

```bash
fed=$(rpm -E %fedora)
sudo curl -fsSL -o /etc/yum.repos.d/_copr_techneut92-gpoc-dw.repo \
  "https://copr.fedorainfracloud.org/coprs/techneut92/globalprotect-openconnect-dw/repo/fedora-$fed/techneut92-globalprotect-openconnect-dw-fedora-$fed.repo"
rpm-ostree install globalprotect-openconnect-dw
systemctl reboot
```

Or grab the `.rpm` from the
[release](https://github.com/techneut92/GlobalProtect-Service/releases),
built on Fedora 44 (it needs glibc 2.42 or newer):

```bash
sudo dnf install ./globalprotect-openconnect-dw-*.rpm
```

---

### RHEL / AlmaLinux / Rocky / CentOS Stream 10

The same COPR repo builds for Enterprise Linux 10 via EPEL:

```bash
sudo dnf install epel-release
sudo dnf copr enable techneut92/globalprotect-openconnect-dw
sudo dnf install globalprotect-openconnect-dw
```

The `.rpm` on the release page needs glibc 2.42 (Fedora 43 or newer), more
than Enterprise Linux 10 has. On EL 10, take the COPR build; COPR can build
1.7.0 for EL 10 only when its Rust is 1.95 or newer.

> EL **9** is not built: its Rust (1.84) is older than the 1.95 the backend
> needs.

---

### Debian / Ubuntu

**Ubuntu 26.04** — install (and auto-update) from the apt repo:

```bash
. /etc/os-release   # uses VERSION_ID, e.g. 26.04
sudo mkdir -p /etc/apt/keyrings
curl -fsSL "https://download.opensuse.org/repositories/home:Techneut92:gp-client/xUbuntu_$VERSION_ID/Release.key" \
  | gpg --dearmor | sudo tee /etc/apt/keyrings/gp-client.gpg >/dev/null
echo "deb [signed-by=/etc/apt/keyrings/gp-client.gpg] https://download.opensuse.org/repositories/home:Techneut92:gp-client/xUbuntu_$VERSION_ID/ /" \
  | sudo tee /etc/apt/sources.list.d/gp-client.list
sudo apt update && sudo apt install globalprotect-openconnect-dw
```

**Any other Debian/Ubuntu** — download the `.deb` from the
[release](https://github.com/techneut92/GlobalProtect-Service/releases) and
install it directly. The prebuilt package runs on **Debian 12+ and Ubuntu 22.04+**
(glibc ≥ 2.34):

```bash
sudo apt install ./globalprotect-openconnect-dw_*.deb
```

> Only Ubuntu 26.04 has an apt repo (its Rust is new enough to build from
> source); on older Debian/Ubuntu use the manual `.deb`.

---

### Arch

```bash
sudo pacman -U ./globalprotect-openconnect-dw-*.pkg.tar.zst
```

Or build an AUR package from its PKGBUILD in this repository:
`packaging/aur/globalprotect-openconnect-dw` builds the release tag and
`packaging/aur/globalprotect-openconnect-dw-git` the newest commit on `main`
(`makepkg -si` in that directory). They are not on the AUR yet.

---

### Alpine

Alpine 3.24 or newer:

```bash
sudo apk add --allow-untrusted ./globalprotect-openconnect-dw-*.apk
```

---

A generic `…bin.tar.xz` is attached to every release for a manual,
distro-agnostic install.

## Usage

The desktop app (**GP Client**) is documented in its own repository —
[github.com/techneut92/gp-client](https://github.com/techneut92/gp-client). Below
is the command-line client.

### Command line (`gpclient`)

The tunnel runs as root, so `connect`/`disconnect` need `sudo`.

```
Usage: gpclient [OPTIONS] <COMMAND>

Commands:
  connect     Connect to a portal (or gateway) server
  disconnect  Disconnect from the server
  launch-gui  Handle the browser-SSO `globalprotectcallback:` URL (scheme handler)
  hip         Generate a HIP report
  help        Print this message or the help of the given subcommand(s)

Global options:
      --ignore-tls-errors   Ignore TLS certificate errors
      --fix-openssl         Extended OpenSSL compatibility mode
  -v, --verbose...          -v debug, -vv trace
  -q, --quiet...            -q warnings, -qq errors
```

#### `gpclient connect <SERVER> [OPTIONS]`

By default `<SERVER>` is treated as a **portal** (prelogin → gateway list →
gateway login); pass `--as-gateway` to connect straight to a gateway.

| Option | Purpose |
| --- | --- |
| `-g, --gateway <NAME>` | Pick a gateway (otherwise prompts in portal mode) |
| `--as-gateway` | Treat `<SERVER>` as a gateway, not a portal |
| `-u, --user <USER>` | Username (prompts if omitted) |
| `--passwd-on-stdin` | Read the password from stdin |
| `-c, --certificate <CERT>` | Client cert: a PEM/PKCS#12 file **or a `pkcs11:` URI** (smart card) |
| `-k, --sslkey <KEY>` · `-p, --key-password <PW>` | Separate key file / passphrase |
| `--browser [BROWSER]` | External-browser SSO — auto / `default` / `remote` (headless) / path |
| `--cookie-on-stdin` | Read the portal cookie from stdin, such as `gpauth`'s output |
| `--cookie-cache[=PATH]` · `--cookie-file <PATH>` | Keep the portal cookie between connects (off by default, see below) |
| `--hip [SCRIPT]` · `--hip-user <USER>` | Host Integrity Protection reporting |
| `-s, --script <FILE>` · `-i, --interface <IFNAME>` · `-S, --script-tun` | Tunnel routing / device |
| `-m, --mtu <N>` · `--disable-ipv6` · `--reconnect-timeout <SECS>` | Tunnel tuning |
| `--engine <openconnect\|native>` | The [tunnel engine](#tunnel-engine), on Linux; without it `/etc/gpservice/tunnel.conf` decides, or else it is `native`. `openconnect` is deprecated |
| `--proxy <URL>` · `--proxy-credentials <PATH>` | Sign in and tunnel through an HTTP or SOCKS5 [proxy](#proxy), on Linux with the `native` engine |
| `--os <Linux\|Windows\|Mac>` · `--os-version` · `--client-version` · `--user-agent` | Reported client identity; the client version defaults to the official client of the OS: 6.3.3-619 (Linux), 6.3.3-650 (Windows), 6.3.3-915 (Mac) |

`gpclient disconnect [--wait <SECS>]` tears the tunnel down.

**Cookie cache.** `gpclient connect` keeps the portal cookie only when asked
to: `--cookie-cache` keeps it in `$HOME/.config/gpclient/cookie.json`,
`--cookie-cache=PATH` or `--cookie-file PATH` in another file. The cache
records the computer's host ID and the user, and is used only with the same
host ID and, with `--user`, the same user. It is written only after a gateway
accepted the cookie and offered a tunnel, and never holds a password. Its
directory must belong to you or to root and be writable only by its owner.
`--no-cookie-cache` is still accepted; without the options above the cache is
off anyway.

Version 1.7.0 removed `--hidpi`, `--clean` and `--default-browser`: they
belonged to a sign-in window `gpauth` no longer has. Use `--browser default`
for the system browser.

#### Examples

```bash
# Smart card (YubiKey PIV) against a gateway — the fork's headline feature:
sudo gpclient connect gp.acme.example --as-gateway \
  --certificate 'pkcs11:manufacturer=piv_II;id=%03;type=cert'

# Portal mode, pick a gateway non-interactively:
sudo gpclient connect gp.acme.example --gateway "Gateway-EU"

# Username / password (password from stdin, never argv):
echo "$PW" | sudo gpclient connect gp.acme.example --user you --passwd-on-stdin

# External-browser SSO (SAML):
sudo -E gpclient connect gp.acme.example --browser
# …or pipe the cookie from gpauth:
gpauth gp.acme.example --browser 2>/dev/null | sudo gpclient connect gp.acme.example --cookie-on-stdin

sudo gpclient disconnect
```

Use `--browser remote` on headless hosts to get a URL you complete elsewhere.

With `--browser`, the browser hands the sign-in back through a
`globalprotectcallback:` link, which reaches `gpclient connect` only when
`gpclient launch-gui` handles that scheme. GP Client registers the scheme for
itself, so use `--browser remote` and paste the link into the terminal, or,
with the Nix package, which installs `gpclient.desktop`, make `gpclient` the
handler:

```bash
xdg-mime default gpclient.desktop x-scheme-handler/globalprotectcallback
```

### Backend service (`gpservice`)

`gpservice` is the root D-Bus service that GP Client connects through. D-Bus
starts it on the first call, and it exits after a minute without a VPN
connection, a connected client or an authorised call.

- **Protocols.** It serves protocol 6, for GP Client 2.0, on
  `io.github.techneut92.GPService2` and protocol 5, for GP Client 1.6.1, on
  `io.github.techneut92.GPService1`, both on `/io/github/techneut92/GPService`
  of the bus name `io.github.techneut92.GPService`. Both share one
  connection, so either GP Client version works with this backend.
- `gpservice --version` prints `gpservice 1.7.0 (<commit>)`;
  `gpservice --protocol` prints the protocol range, `5 6`, without starting
  the service.
- **Upgrades.** Every package runs `gpservice --stop-idle` after an install or
  upgrade. It stops a running backend that has no VPN connection up, so the
  next connection starts the installed version, and exits with 0 when no
  backend is left running, 3 when the running one has a connection and was
  left alone, and 1 on another error. A backend with a connection keeps
  running; once the connection ends it exits within a minute. On rpm-ostree,
  the reboot into the new deployment starts the new version.

### Tunnel engine

On Linux, GP Client runs the tunnel on its own engine, `native`. Network load
balancing (NLB) and a proxy have not been tried on a real gateway yet, only
against one built for tests.

**The openconnect engine is deprecated** and will be removed soon. If `native`
does not work with your gateway, you can go back to openconnect for now:

- choose openconnect in the connection settings of an identity,
- put `engine = openconnect` in `/etc/gpservice/tunnel.conf`, for every
  identity that makes no choice, and add your gateway to the `gateways` line if
  the file has one,
- or use `gpclient connect --engine openconnect` on the command line.

Then connect again, and please
[report what does not work](https://github.com/techneut92/GlobalProtect-Service/issues),
without the name of your gateway: once openconnect is gone, only `native` is
left to connect with. While a connection runs on openconnect, the journal says
so once, with what to change.

No package ships the file. The app shows the choice of the engine, and the one
for `rekey`, when the installed backend has it.

```
# native (default) or openconnect.
engine = openconnect
# Optional: only for these gateways, separated by spaces. Without this line
# the engine is for every gateway.
gateways = vpn1.example.com vpn2.example.com
# Optional, native only: a proxy, http://host:port or socks5://host:port.
# proxy = http://proxy.example.com:3128
```

| Key | Values |
| --- | --- |
| `engine` | `native` (default) or `openconnect` (deprecated) |
| `gateways` | The hosts that `engine` is for; other gateways use the default engine |
| `rekey` | When `native` renews the tunnel's keys: `on-loss` (default, only after ESP was lost), `gateway` (a minute before the gateway's interval is over), `lifetime` (shortly before the session ends), `off`, or a number of seconds from 60 to 86400 |
| `native` | `allowed` (default) or `off`, which gives openconnect whatever `engine`, the app or `--engine` says |
| `proxy` | The [proxy](#proxy) of every connection that names none itself: `http://host:port` or `socks5://host:port` |

- **Which setting wins:** `native = off`, then what the identity chooses in the
  app or `--engine` of `gpclient connect`, then the file, then the default. For
  `rekey` it is the identity, then the file, then the default; `gpclient` has no
  option for it.
- **With `rekey = on-loss`** the keys last as long as ESP works. When ESP is lost,
  the tunnel goes on over HTTPS, and after two minutes new keys usually bring ESP
  back. If ESP is blocked for good, that try costs a gap of up to 5 seconds, and
  the tunnel stays on HTTPS. A gateway that drops the keys at its interval costs
  a gap of up to half a minute and those two minutes each time. If yours ends the
  session at that interval, set `rekey = gateway`.
- `gpservice` reads the file at the start of every connection, and so does
  `gpclient connect` on Linux. On other systems `gpclient` always runs
  openconnect.
- **The file must be safe:** a regular file of at most 4 KiB, owned by root and
  not writable by group or others, in directories for which the same holds, and
  no symbolic link. Any other file is ignored as a whole, `native = off` and
  `proxy` included, and the connection uses the engine that the identity or `--engine`
  chose, or else the default.
- A line with an unknown key or a bad value is ignored; the others count. A
  `proxy` line that cannot be used, or a line that may be meant as one, is
  different: a connection that names no proxy itself is refused until the line is
  right or gone.
- The journal has a warning for everything that is ignored, and names the
  engine of each connection and where the choice comes from:
  `journalctl _COMM=gpservice | grep tunnel`. `gpclient connect` prints the
  same lines.
- There is no automatic switch. If `native` cannot serve a gateway, the
  connection ends, and the app and the journal say why. `gpclient connect` ends
  with an error that says why. `native = off` in the file goes back to
  openconnect for the whole machine, whatever an identity or `--engine` chose.

### Proxy

On Linux the `native` engine can connect through an HTTP proxy (`CONNECT`) or a
SOCKS5 proxy, which then carries the sign-in and the tunnel. Set it in the app
if it has the setting, with `gpclient connect --proxy`, or for the whole machine
with `proxy` in `/etc/gpservice/tunnel.conf`. The first two go before the file.

A user name and password never go into the URL. For the proxy of `tunnel.conf`
they go into `/etc/gpservice/proxy-credentials`, a file of root with mode 600:

```
username = alice
password = correct horse # battery
```

The password is all that follows the `=`, without the spaces around it, so it
needs no quotes, and a `#` belongs to it.

For `--proxy`, name such a file with `--proxy-credentials`; it must belong to you
or to root, with mode 600.

- With the openconnect engine a connection that has a proxy is refused, and
  nothing ever goes past the proxy.
- The proxy may ask for a user name and password (Basic for HTTP), and for
  nothing else such as NTLM or Kerberos. ESP is off, so the tunnel runs over TLS.
- If the proxy runs on this machine and the VPN takes all traffic, give the server
  that the proxy itself connects to a route of its own outside the tunnel.
- A browser that you sign in with follows its own proxy settings.
- Without a proxy set here, `gpclient` still takes `HTTPS_PROXY` from the
  environment for its sign-in, but not for the tunnel.

## Building from source

### CLI + backend

Prerequisites: [Rust 1.95+](https://www.rust-lang.org/tools/install) and
OpenConnect build deps (`autoconf`, `automake`, `libtool`, `pkg-config`,
`libxml2`, `gnutls`, `p11-kit`, `nettle`, `gmp`, `zlib`, `lz4` dev packages),
plus `pkexec`.

```bash
git clone https://github.com/techneut92/GlobalProtect-Service.git
cd GlobalProtect-Service
git submodule update --init --recursive
make build           # or: cargo build --release -p gpclient -p gpservice -p gpauth
sudo make install
```

Build options: `OFFLINE=1` (vendored deps). A DevContainer
(`.devcontainer/`) is provided for a reproducible toolchain.

`make rpm`, `make deb`, `make pkgbuild` and `make apk` build a package into
`.build/`. A release candidate takes `PRERELEASE=rc.N` (`make rpm
PRERELEASE=rc.1`), or a `PRERELEASE` file holding `rc.N`, which CI writes
for a `vX.Y.Z-rc.N` tag. Its tarball and `make version` say `1.7.0-rc.1`,
and its packages take a version that sorts below the release: rpm and deb
`1.7.0~rc.1`, Arch `1.7.0rc1` (pacman sorts a tilde above the release) and
apk `1.7.0_rc1`. `make package-versions` prints them.

## Distribution roadmap

Release artifacts are produced automatically by CI on each `vX.Y.Z` tag
(`.github/workflows/build.yaml`) and attached to the GitHub release with a
`SHA256SUMS` file. A `vX.Y.Z-rc.N` tag publishes a GitHub prerelease only,
with the notes under `[Unreleased]` in `changelog.md`; the other channels
take final releases. The channels:

- **GitHub Releases:** `.rpm`, `.deb`, `.pkg.tar.zst`, `.apk` and
  `.bin.tar.xz`. Live.
- **Fedora COPR:** the backend `.rpm`, built and published from the release
  pipeline once the RPM install test passes:
  `dnf copr enable techneut92/globalprotect-openconnect-dw`. It also covers
  RHEL, AlmaLinux, Rocky and CentOS where their Rust is new enough (see the
  note above). Live.
- **Arch AUR:** `globalprotect-openconnect-dw` and
  `globalprotect-openconnect-dw-git`; the PKGBUILDs are in `packaging/aur`,
  publishing is not set up yet.
- **Debian/Ubuntu PPA and openSUSE OBS:** constrained, as building needs
  Rust 1.95 or newer, so these source-build services work only on distros
  that ship a recent Rust (Fedora, openSUSE Tumbleweed, the newest EL and
  Ubuntu). Debian 13 and older and Ubuntu LTS ship an older Rust; their users
  take the prebuilt `.deb` from GitHub Releases. The prebuilt `.rpm` needs
  glibc 2.42, so Enterprise Linux has no 1.7.0 package yet.
- **NixOS flake:** `flake.nix` builds the whole workspace from source and is
  checked in CI (`.github/workflows/nix.yaml`). Use the git fetcher so the
  submodules come along (the `github:` shorthand omits them):
  `nix build 'git+https://github.com/techneut92/GlobalProtect-Service?submodules=1#default'`.
- **Docker image:** CLI only (`gpclient`, `gpauth`); the CI job exists,
  publishing is switched off.

## Support

If this project saves you some time, you can support its development:

- **Ko-fi** — [ko-fi.com/techneut92](https://ko-fi.com/techneut92) (one-off tips, no account needed)
- **Revolut** — [revolut.me/techneut92](https://revolut.me/techneut92)
- **Ethereum (ETH)** — `0x15d9B8383A7cbe9f99F72aC29106C53bbcf4ea40` (Ethereum network; ETH / ERC-20 only)

[![ko-fi](https://img.shields.io/badge/Support%20me%20on-Ko--fi-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/techneut92)
[![Revolut](https://img.shields.io/badge/Revolut-tip-0666EB?logo=revolut&logoColor=white)](https://revolut.me/techneut92)

## License

**GPL-3.0-only.** © 2026 Dylan Westra (techneut92), © Kevin Yue and the
GlobalProtect-openconnect contributors. See [LICENSE](./LICENSE) and
[CHANGES.md](./CHANGES.md) (GPLv3 §5a change notices).

| Component | License |
|-----------|---------|
| [gpservice](./apps/gpservice) | [GPL-3.0](./apps/gpservice/LICENSE) |
| [gpclient](./apps/gpclient) | [GPL-3.0](./apps/gpclient/LICENSE) |
| [gpauth](./apps/gpauth) | [GPL-3.0](./apps/gpauth/LICENSE) |
| [gpapi](./crates/gpapi) | [MIT](./crates/gpapi/LICENSE) |
| [common](./crates/common) · [auth](./crates/auth) · [openconnect](./crates/openconnect) · [tunnel-types](./crates/tunnel-types) · [gp-testgw](./crates/gp-testgw) | GPL-3.0 ([common](./crates/common/LICENSE), [auth](./crates/auth/LICENSE), [openconnect](./crates/openconnect/LICENSE), [tunnel-types](./crates/tunnel-types/LICENSE), [gp-testgw](./crates/gp-testgw/LICENSE)) |
| [gpst](./crates/gpst) | [GPL-3.0](./crates/gpst/LICENSE) |
| [gpst-core](./crates/gpst-core) | [GPL-3.0](./crates/gpst-core/LICENSE) |
| [gpst-windows](./crates/gpst-windows) | [GPL-3.0](./crates/gpst-windows/LICENSE) |
| [hip-report](./crates/hip-report) | [GPL-3.0](./crates/hip-report/LICENSE) |
| OpenConnect, built into the backend from `crates/openconnect/deps/openconnect` | [LGPL-2.1](./crates/openconnect/deps/openconnect/COPYING.LGPL) |
| libxml2, built into the release packages from `crates/openconnect/deps/libxml2` | [MIT](./crates/openconnect/deps/libxml2/Copyright) |
| [vpnc-script](./packaging/files/usr/libexec/gpclient/vpnc-script), from openconnect's vpnc-scripts | GPL-2.0-or-later |

The rpm, deb, Arch, AUR, apk and binary packages carry the licence texts of
the backend, gpapi, OpenConnect and libxml2: in
`/usr/share/licenses/<package>`, and for the deb in
`/usr/share/doc/globalprotect-openconnect-dw/copyright`.
</content>
</invoke>
