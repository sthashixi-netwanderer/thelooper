# TheLooper

[![Linux packages](https://github.com/sthashixi-netwanderer/thelooper/actions/workflows/linux.yml/badge.svg?branch=main)](https://github.com/sthashixi-netwanderer/thelooper/actions/workflows/linux.yml)
[![Windows and macOS installers](https://github.com/sthashixi-netwanderer/thelooper/actions/workflows/standalone.yml/badge.svg?branch=main)](https://github.com/sthashixi-netwanderer/thelooper/actions/workflows/standalone.yml)

TheLooper is a desktop controller for system-wide Tor routing. It runs as a regular user and delegates networking to a local service. The service starts at boot with routing **off** unless you enable automatic connection.

## Download a test build

Sign in to GitHub, open [Linux packages](https://github.com/sthashixi-netwanderer/thelooper/actions/workflows/linux.yml) or [Windows and macOS installers](https://github.com/sthashixi-netwanderer/thelooper/actions/workflows/standalone.yml), and select a successful **main** run. Download the matching ZIP under **Artifacts** and extract it. Each ZIP includes `SHA256SUMS` for the files inside. Artifacts expire according to GitHub's retention policy.

| Platform | Package | Artifact |
| --- | --- | --- |
| Linux x86-64, glibc 2.39+ | `.AppImage` | `TheLooper-linux-x86_64-unsigned` |
| Debian 13 / Ubuntu 24.04 x86-64 | `.deb` | Same Linux ZIP |
| Fedora x86-64 | `.rpm` | Same Linux ZIP |
| Arch Linux / CachyOS x86-64 | `.pkg.tar.zst` | Same Linux ZIP |
| Windows 11 x64 | Self-contained `.exe` | `TheLooper-windows-x86_64-unsigned` |
| macOS 14+ Apple silicon | Self-contained `.pkg` | `TheLooper-macos-aarch64-unsigned` |
| macOS 14+ Intel | Self-contained `.pkg` | `TheLooper-macos-x86_64-unsigned` |

**These are unsigned test builds.** A checksum helps detect corruption. It does not authenticate a publisher. The workflows test the code and packaging; full desktop installation, live routing, DNS leak checks and recovery still need testing on each target OS. Read the [Windows and Mac test matrix](packaging/native/README.md) before relying on these builds for privacy.

### Windows and Mac

Install from the local desktop of the account that will control routing. Open the matching installer and approve the administrator prompt. The installer includes Tor, GeoIP data and sing-box and registers the service. Open **TheLooper** from Start or Applications. Ordinary use requires no proxy settings, extra account or separate Tor installation. If the service is missing, run the installer again. The designated console account and local administrators have access to the privileged service.

On Windows, remove TheLooper through **Settings → Apps → Installed apps**. On Mac, in Finder choose **Go → Go to Folder**, enter `/Library/Application Support/TheLooper` and open **Uninstall TheLooper**. Quit the interface before upgrading or removing. Use **Clear history** first if you want to remove saved comparisons too.

### Linux

Choose one distribution format. For a native package, open it in your distribution’s package installer and launch **TheLooper** from the desktop menu. For the AppImage, allow it to run as a program in your file manager’s permissions dialog, then open it. Some desktops block executable files or lack a graphical package installer.

Linux requires a systemd desktop with polkit, a graphical authentication agent and working graphics drivers. Native packages declare system dependencies. The AppImage bundles the application and selected display libraries, and uses the host’s Tor, GeoIP data, nftables, conntrack and curl. It may need internet access for first-run setup. When prompted, authorize `thelooperd install` to configure the service. Missing runtime packages are requested via APT, DNF or pacman. The GUI stays under your desktop account. Cancellation leaves a **Retry setup** button.

Disconnect and quit before upgrading or removing a package. Removing the AppImage file alone leaves its installed service in place. See [Linux build, test and removal notes](packaging/linux/README.md).

## Using TheLooper

1. Leave **Exit country** on **Automatic** for the widest choice of exits, or open the dropdown to choose a country. Changing the country while connected restarts Tor.
2. Click **Connect**. Existing connections may break when routing changes. The app checks the public IP using the ordinary system connection to [Tor Check](https://check.torproject.org/api/ip). **Tor verified** means that request returned a Tor exit. The country code comes from Tor’s local GeoIP database when available. Check again under **Connection details → Check IP** or open [Tor Check](https://check.torproject.org/) in a fresh browser tab.
3. **Disconnect** restores normal networking. Closing the window leaves the service and any active route running. Starting the service at boot leaves routing off by default. Automatic connection on service start is optional in Settings.

Open the top-right menu for settings. **Connection details** also shows connection time, traffic rates, **New identity** and the activity log. Linux also reports blocked packets.

## System tray

Close the window to keep TheLooper in the Windows tray, the Mac menu bar or a Linux StatusNotifierItem panel such as XFCE. Open the loop icon’s menu to **Connect** or **Disconnect**. The window and tray share the same status and verified exit IP. Gray means off, amber means in progress, mint means verified, and coral means the connection needs attention.

Click the icon, choose **Show TheLooper**, or launch the app again to reopen the window. **Quit TheLooper** removes the tray icon and exits the interface. To restore direct networking, choose **Disconnect** before quitting. On desktops without a compatible tray, closing the window exits the interface; reopen it from the desktop menu to manage the route.

## Exit and DNS history

Open **Connection details → Address history** to review checked Tor exit IPs, DNS resolver addresses and times. **Settings → Avoid previous exit IPs and DNS** is off by default. Turn it on to compare both addresses against the saved history. If either has been seen before, or the DNS check fails, TheLooper requests up to two more Tor identities, respecting Tor’s cooldown. If it still cannot confirm a fresh pair, it keeps Tor active and shows a warning in the window and tray. You can still disconnect at any time.

The desktop app records verified exits while the window or tray is running. After a successful Tor check, `thelooper-dns` queries a unique hostname through Tor’s local DNS port, then fetches the resolver result through Tor from `edns.ip-api.com`, the DNS service used by [Whoer](https://whoer.to/). This sends the test service a fresh lookup and an HTTPS request. A resolver can serve many exits, and separate requests can use different circuits. The result is a sample; Tor cannot guarantee unique addresses for every connection. Traffic remains on Tor during retries. Existing connections may keep their original circuits.

The desktop account stores the preference and observations in plain text, excluding browsing destinations and direct-IP checks. **Clear history** asks for confirmation and removes the saved comparisons. It does not change the service journal. Demo history stays in memory.

- Windows: `%LOCALAPPDATA%\thelooper\addresses.json`
- Mac: `~/Library/Application Support/thelooper/addresses.json`
- Linux: `~/.local/state/thelooper/addresses.json` (or under `$XDG_STATE_HOME`)

## What changes

- **Windows and Mac:** a virtual network interface captures traffic. Captured IPv4 TCP goes to Tor SOCKS, and intercepted port 53 DNS queries go to Tor DNSPort. The tunnel rejects captured unsupported UDP, ICMP and IPv6 traffic. Tor connects to relays through a separate authenticated loopback proxy. If Tor stops after connecting, the service keeps the tunnel during recovery. **If the tunnel or service itself stops, direct access may resume.** There is no independent kill switch. Existing connections, explicitly bound interfaces, local networks, more-specific routes, VMs and competing VPNs can bypass these routes. Avoid combining them with TheLooper.
- **Linux:** nftables redirects host-originated IPv4 TCP to Tor. Ordinary external UDP DNS goes to Tor’s DNSPort, which supports A, AAAA and PTR. TCP DNS uses the TCP path. Other UDP, ICMP, external IPv6 and normal LAN access are blocked for ordinary apps. Local loopback, the Tor system account and optional DHCP renewals are exceptions. Forwarded VM/container traffic and separate network namespaces are outside this scope. Connect and disconnect flush the host connection-tracking table.
- Routing affects all desktop users and may interrupt video calls, games, VPNs and remote administration. Avoid running another VPN or reloading firewall rules while using TheLooper.
- The exit IP and country can differ between connections or sites. A country restriction can fail when no suitable exit exists. **New identity** requests new circuits for new connections; it does not clear cookies. Browser location permission, Wi-Fi location, logins and fingerprinting can still identify you. The [Tor Project recommends Tor Browser](https://support.torproject.org/tor-browser/security/using-tor-with-other-browsers/) for anonymity.
- A successful IP check is a point-in-time observation. If the checker is unavailable, the UI reports an unverified route. Initial connection failures can roll back to direct networking. After a connected Tor process fails, filtering normally stays on during recovery. This is not a permanent, boot-time kill switch.

## Linux system integration and recovery

The [polkit prompt](https://polkit.pages.freedesktop.org/polkit/pkexec.1.html) authorizes `/etc/systemd/system/thelooperd.service`. The root-owned daemon is `/usr/lib/thelooper/thelooperd` for distribution packages or `/usr/local/lib/thelooper/thelooperd` for an AppImage or local desktop bundle. Only root and the installing UID may use `/run/thelooper/ctl.sock`. Settings live under `/etc/thelooper`, Tor data under `/var/lib/thelooper/tor`. The daemon logs operational messages and checked IP addresses to the system journal. Only approve installation from a trusted build.

If the interface cannot disconnect, use `thelooper down` with a distribution package or `~/.local/share/thelooper/thelooper down` with the developer bundle. For emergency recovery if the service is unreachable, run `sudo systemctl stop thelooperd.service`, then `sudo /usr/lib/thelooper/thelooperd cleanup` for a package or `sudo /usr/local/lib/thelooper/thelooperd cleanup` for the AppImage or developer bundle. This removes TheLooper’s own firewall tables and temporary state. Start the service again through the app. For diagnosis use `journalctl -u thelooperd.service -b`.

## Linux development

The local desktop bundle includes the GUI, CLI and installer. To recreate it from source on a development machine with Rust, GPUI Linux build dependencies, binutils and a desktop polkit agent, run `bash packaging/install-desktop.sh` (or append `release` for an optimized build). A standalone `cargo build -p thelooper-gui` does not build the companion daemon. `--demo` is simulated and never installs a service. Use `cargo test --workspace --locked` for the offline suite, `cargo test -p thelooperd --test live_tor -- --ignored` for live Tor, and `unshare -Urn target/debug/thelooperd fw-selftest` for an isolated firewall check. Never run the firewall self-test in the host network namespace.

The editable [VectorCraft logo](packaging/thelooper.vectorcraft) and its SVG and PNG exports live in `packaging/`. After installing the bundle, `/usr/bin/python packaging/check-tray.py` exercises the demo on a private session bus and X server (requires Xvfb, xdotool, dbus-python, PyGObject and python-xlib). `bash packaging/check-desktop.sh` checks the demo window with FFmpeg and Tesseract.

References: [Tor manual](https://man.archlinux.org/man/tor.1.en) (TransPort, DNSPort, ExitNodes), [Tor’s SOCKS protocol](https://spec.torproject.org/socks-extensions.html) (UDP limitations).
