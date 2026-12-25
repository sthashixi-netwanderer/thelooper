# Native test installers

Use a native x64 Windows 11 builder or an Intel or Apple silicon Mac running macOS 14 or later. The build requires Rust stable, Python 3.11.4+, Go 1.26+, a network connection and the native developer tools (MSVC with Windows SDK and Inno Setup 6.3+, or Xcode with command-line tools). These are builder dependencies. The installer carries the application, service, Tor, GeoIP files and sing-box. The installed program uses the system copy of curl for HTTPS checks.

`runtime.py` pins SHA-256 checksums for Tor Expert Bundle 16.0.4, sing-box 1.14.11 source, Wintun 0.14.1 and GPL text. It builds sing-box with `with_gvisor` to support older macOS releases and verifies the embedded Windows driver library. The installers include runtime notices, sing-box source, dependency archives and offline rebuild instructions under `sources` in the Windows app directory or Mac app’s `Contents/Resources`.

The [workflow](../../.github/workflows/standalone.yml) runs tests first, then calls the same build driver on each architecture. For a local build run the matching command from the repository root:

```text
python -B packaging/native/stage.py --target windows-x86_64
python3 -B packaging/native/stage.py --target macos-aarch64
python3 -B packaging/native/stage.py --target macos-x86_64
```

The driver uses a fresh temporary stage. It checks binary architectures and asks the staged `tor --verify-config` and `sing-box check` to validate the exact generated settings before creating the installer. This check never starts routing. Build outputs are under `target/installers/`. CI retains them as unsigned artifacts. No automatic signing or publishing occurs. Windows SmartScreen or macOS Gatekeeper may prevent opening unsigned builds. A public release needs final redistribution review, Authenticode signing on Windows, and Developer ID signing and notarization on macOS.

## Service behavior

The Windows service is `TheLooper` (LocalSystem) with local named pipe `\\.\pipe\TheLooper`. The macOS launchd job is `org.thelooper.service` (root) with socket `/var/run/thelooper/ctl.sock`. The interactive console account is recorded during setup, including when another administrator grants approval. Service data, generated configuration, controller cookie and child executables live in the restricted `service` folder under Program Files\TheLooper or `/Library/PrivilegedHelperTools/org.thelooper.service`. The desktop app uses its own account for address history. Reinstalling from another console account changes who controls the service.

The service starts a TUN with one authenticated upstream listener on `127.0.0.1:19056` for Tor relay connections. Captured IPv4 TCP uses Tor SOCKS on port 9055. Intercepted DNS uses Tor DNSPort 53053. The proxy and Tor controller credentials stay in the service directory. Tor Check runs through the system route. The Whoer resolver sample uses Tor’s local listeners explicitly. A good result from either check does not prove that every program or DNS query followed the same path.

The service checks for the Windows adapter named `TheLooper` or the Mac tunnel address `172.31.253.1` during operation and waits for removal on Disconnect. This is a check of the interface only. Verify the resulting DNS and route tables separately on each OS. A failed postinstall attempts to restore the previous service owner. If an upgrade is interrupted during file replacement, run setup again from the original account to repair it.

## Release gates

Run every row on **Windows 11 x64, macOS 14+ Intel and macOS 14+ Apple silicon**, using disposable machines with local console access. Never exercise routing on a machine that depends on a remote session. Record OS version, architecture, installer checksum and results. The automated build does not install packages or change routes.

| Check | Required evidence |
| --- | --- |
| Clean installation and upgrade | Install offline from a standard user desktop, approve with a different admin, verify console ownership and a non-elevated UI. No owner means setup stops. No manual runtime install. Upgrade stops the old service. |
| Access and boot | Validate restricted service files and IPC from two users. Only the designated user and privileged administrators can control it. Reboot: the service starts and routing stays off by default. |
| Desktop | Verify icon in launcher, task manager/Dock, window and tray/menu bar. Close, reopen and relaunch: one instance. Connect and Disconnect work with no open window. Quit leaves routing alone. |
| Network | Compare a fresh browser and system curl with a direct baseline. Inspect physical-interface captures for direct public TCP, DNS, unsupported UDP and IPv6. Ordinary new connections escaping Tor, ordinary external DNS leaks, and captured unsupported UDP forwarded to the network block release. Check LAN DNS, sleep/wake, Wi-Fi changes, VPNs, existing sockets, explicit interface binding and more-specific routes separately. |
| Identity | Check country changes, verified IP and resolver records, independent duplicate detection, cooldown, retries and warning. Confirm the history never stores browsing destinations. |
| Failure | Cancel bootstrap, simulate timeout and stop Tor after connecting. Captured traffic must stay blocked during Tor recovery. Stop the tunnel: the UI must remove verification and warn that direct access may resume. Stop the service and confirm both children exit. |
| Cleanup | Compare routes, DNS settings and interfaces with baseline after Disconnect, failed setup, upgrade, reboot and uninstall. Verify unrelated proxy/firewall settings are unchanged. Confirm removal of the service and private runtime. |

Linux developers can run `bash packaging/native/check-tunnel.sh /absolute/path/to/test-bundle` with `slirp4netns`, working user namespaces, `tor/tor`, `data/geoip`, `data/geoip6` and `sing-box` for Linux under that directory. This optional live test checks Tor egress, cooldown, Tor failure and restoration in a private network namespace. It cannot validate Windows or macOS drivers, deployment or DNS behavior.
