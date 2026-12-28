# quietvpn

A small VPN client for Windows, written in Rust, for use with a NordVPN account. It connects with
WireGuard (NordLynx servers) and has a command line and a tray app with a map.

**This is an unofficial project. It is not affiliated with, endorsed by or supported by Nord.**
"NordVPN" is named only to say which service it talks to. It can change your routes, DNS settings
and firewall filters. **Use it at your own risk**: it comes with no warranty, and a fault could
leave your traffic unprotected or your PC without internet access. The kill switch in particular
**has not been tested on a live system**.

## Requirements

- Windows 10 or 11, 64-bit, and administrator rights to connect.
- Rust with the MSVC toolchain.
- A NordVPN subscription and an access token from your Nord account page.

## Build and use

    cargo build --release
    powershell -ExecutionPolicy Bypass -File scripts\fetch-wireguard.ps1

The script downloads the official [wireguard-nt](https://git.zx2c4.com/wireguard-nt/about/)
package, checks it and puts `wireguard.dll` next to the programs in `target`. Then:

    quietvpn login < token.txt        # or pipe the access token in
    quietvpn countries | servers [country]
    quietvpn connect [country] [--for SECONDS]    # elevated shell
    quietvpn status | disconnect | logout
    quietvpn dns [nord | custom A [B C] | system]

While connected, DNS outside the tunnel is blocked.

## DNS

`nord` (default) uses Nord's resolvers, `custom` up to three public IPv4 addresses, `system`
leaves this PC's own rules in charge (without a catch-all rule that is Nord's). A change applies
on the next connection.

With `nord` or `custom`, a local catch-all (".") name resolution policy (NRPT) rule is pointed at
those resolvers while connected and put back afterwards. The original is saved in
`HKLM\SOFTWARE\quietvpn` first. A scheduled task, "quietvpn DNS restore", runs a copy of the
program from `Program Files\quietvpn` that restores it if the tunnel dies or the PC restarts, then
removes the task. Group policy and Tailscale rules are never edited. `quietvpn disconnect`
(elevated) also restores a left-over rule by hand.

## Kill switch

Two settings, both off by default, in Settings or from an elevated shell:

    quietvpn killswitch status
    quietvpn killswitch on        # block internet if the VPN drops
    quietvpn killswitch always    # also block internet whenever the VPN is off
    quietvpn killswitch off       # remove every filter and both settings

- `on`: from a successful connect until you disconnect or quit, nothing leaves outside the VPN.
  The block holds while reconnecting and if the tunnel process or the app crashes or is killed.
  It does not survive a restart of the PC.
- `always`: the block also stays after you disconnect and after a restart, including during boot.
  It asks for confirmation first (`--yes` skips the question).

**If you are left without internet**, run `quietvpn killswitch off` as administrator. It needs no
network, no token and no running app, and removes only quietvpn's own filters. Do this before
deleting the program.

While blocked, these still get through: this PC itself (loopback), what is needed to keep a
network link (DHCP and its IPv6 equivalents), local network addresses (but not DNS on ports 53
and 853), the VPN tunnel, [Tailscale](https://tailscale.com) (its adapter, its service and
`100.64.0.0/10`) and quietvpn's own programs.

Limitations:

- **Not tested live.** The filter rules are covered by unit tests only; installing them, removing
  them and behaviour at boot have not been verified on a running system.
- Traffic forwarded for virtual machines or WSL may not pass through the filtered layers.
- Tailscale stays permitted, so names that its DNS service looks up on behalf of other programs
  can leave outside the VPN.
- quietvpn's programs are permitted by their path. Keep them where other users cannot replace
  them, such as the installed copy in `Program Files`.

## Start with Windows, connect automatically

Both are off by default. Set them in Settings, under Startup, or from the command line:

    quietvpn autostart on | off | status       # "on" needs an elevated shell
    quietvpn autoconnect on | off | status

Turning sign-in start on copies `quietvpn-gui.exe`, `quietvpn.exe` and `wireguard.dll` (all
three must be beside the program you run it from) to `Program Files\quietvpn\app`, which only
administrators can change, and makes a logon task that runs that copy elevated, in the tray,
without a prompt. Turning it off removes the task; the files stay. After building a newer
version, run `quietvpn autostart on` from it to replace the copy (status and Settings say when
they differ), then quit and reopen the running app.

Connecting automatically happens whenever the tray app starts. It tries what Quick connect
would choose and, while the network is not ready, tries again for about five minutes. It stops
if you connect or disconnect, if a tunnel or another VPN is already up, or if the token is
missing or rejected. On its own it blocks nothing before the connection is up; see the kill
switch for that.

## Lost connections and clock changes

If the server stops answering (also after sleep or a change of network) or Windows steps the
clock, the tunnel process takes the tunnel down and connects again, waiting 2 seconds and then
longer, up to a minute between tries, until it succeeds, you disconnect, the `--for` time ends
or the token is refused. The window and tray say "Reconnecting". **Without the kill switch,
traffic is not protected during the gap**: routes, DNS and the DNS leak block are all back to
normal, so that names resolve and the service can be reached. A silent server can take up to
about 4.5 minutes to notice; a clock step is noticed within seconds.

A server refuses handshakes older than the newest it has seen from your key. The times each
server was used are kept in `%LOCALAPPDATA%\quietvpn\servers-used.json`, and one that has
seen a later time than the clock now shows is tried last. If you pick such a server by name,
another in its city is used.

## Tray app

    cargo build --release
    target\release\quietvpn-gui.exe

It asks for elevation when it starts and runs the tunnel with `quietvpn.exe`, so keep the two
files together (with the WireGuard DLL, as for the command line). Closing the window leaves it
in the tray; Quit in the tray menu disconnects first. Starting it again shows the running one.

In the window: drag or arrow keys to pan, wheel, double click or `+`/`-` to zoom, click a pin
to connect there, Tab to move between controls, arrows and Enter in the list (Right opens a
country, Left closes it), Esc closes the popover or Settings, else hides the window.
The gear on the card (also "Settings" in the tray menu) holds the account, DNS, kill switch and
startup choices.

    quietvpn-gui --snapshot <dir>   # PNGs of each state, made-up data, no window or network
    quietvpn-gui --bench | more     # software-renderer frame times, off screen

Without elevation, set `__COMPAT_LAYER=RunAsInvoker` for the two commands above. From
PowerShell, pipe the output (or use `Start-Process -Wait`) so the shell waits for them.

The server list is cached in `%LOCALAPPDATA%\quietvpn\servers.json` and refreshed after an hour.

The core is the library crate (`src/lib.rs`); `src/main.rs` is only the command line.

## Licence

quietvpn is licensed under the GNU General Public License, version 3 only (`GPL-3.0-only`); see
[LICENSE](LICENSE).

### Third-party material

- Map: [Natural Earth](https://www.naturalearthdata.com/) v5.1.2, `ne_50m_land` and
  `ne_50m_lakes` (public domain), packed into `assets/land.bin` by `scripts/pack-land.py`
  from the GeoJSON in `nvkelso/natural-earth-vector` at tag `v5.1.2`.
- UI: [Slint](https://slint.dev) 1.19, used here under `GPL-3.0-only`.
- wireguard-nt is downloaded by the script above and is not part of this repository; it has its
  own licence.
