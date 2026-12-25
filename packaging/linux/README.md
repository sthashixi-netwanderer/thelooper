# Building and testing Linux packages

The [Linux workflow](../../.github/workflows/linux.yml) builds a shared x86-64 release on Ubuntu 24.04 (glibc 2.39). It runs the Rust suite, exercises nftables in a disposable network namespace, builds the packages and drives the AppImage in demo mode using a private X display and D-Bus session. It checks the AppImage using the runtime's extract-and-run mode; a desktop FUSE mount needs a separate test.

The installation jobs use Debian 13, Ubuntu 24.04, current Fedora and Arch containers. They install the corresponding package, run the CLI and daemon version checks, check the GUI's dynamic libraries, verify system tools, the Tor account and GeoIP files, and remove the package. These containers do not boot systemd, run polkit dialogs or route host networking. CI never enables Tor routing on the runner.

## Local builds

Use the dependencies listed in the workflow. In particular, the packaging step needs binutils, `gettext-base` for `envsubst`, `desktop-file-utils` and `squashfs-tools`. From the repository root:

```sh
cargo test --locked --workspace --release
cargo build --locked --workspace --release
bash packaging/linux/tools.sh "$PWD/target/linux-tools"
PATH="$PWD/target/linux-tools:$PATH" APPIMAGE_RUNTIME="$PWD/target/linux-tools/runtime" bash packaging/linux/build.sh
(cd target/installers/linux && sha256sum -c SHA256SUMS)
```

`tools.sh` downloads nFPM and the x86-64 AppImage runtime and checks both hashes before use. The Debian, RPM and Arch packages install the GUI and daemon under `/usr/lib/thelooper`, the CLI and GUI launcher under `/usr/bin`, and desktop files under `/usr/share`. The AppImage temporarily copies its GUI and helper into a private cache directory so the privileged setup process can read the helper outside a user-only FUSE mount. Its service persists independently of that cache.

## Before distributing a build

On a disposable desktop for each distribution, verify first-launch setup, cancellation and retry, reboot with routing off, tray activation, exit and DNS checks, and restoration of ordinary networking after Disconnect. Check the distribution's default firewall, AppArmor or SELinux configuration. Exercise upgrade and removal with a configured service. Avoid machines that rely on remote network access.

## Removal

Use **Clear history** first if you want to delete saved addresses. Disconnect and quit. Remove a native package with the same package manager that installed it. Its removal script targets only a unit using the package's daemon path. Service data and settings may remain.

For an AppImage or developer bundle, an administrator can check `systemctl cat thelooperd.service` for the `/usr/local/lib/thelooper/thelooperd` path. Only for that installation, disable and stop the service with `sudo systemctl disable --now thelooperd.service`, remove `/etc/systemd/system/thelooperd.service` and `/usr/local/lib/thelooper/thelooperd`, and run `sudo systemctl daemon-reload`. The AppImage file can then be deleted. Remove the old service before changing between a distribution package and the AppImage.
