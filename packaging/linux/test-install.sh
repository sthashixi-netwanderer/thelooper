#!/usr/bin/env bash
# Run only in a disposable container with /packages mounted read-only.
set -euo pipefail
[[ -f /.dockerenv && $PWD == /packages ]]
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
owner=tor
if command -v apt-get >/dev/null; then
    owner=debian-tor
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends ./*.deb
    remove=(apt-get remove -y thelooper)
elif command -v dnf >/dev/null; then
    dnf install -y ./*.rpm
    remove=(rpm -e thelooper)
else
    pacman -Syu --noconfirm
    pacman -U --noconfirm ./*.pkg.tar.zst
    remove=(pacman -R --noconfirm thelooper)
fi
set -x
thelooper --version
/usr/lib/thelooper/thelooperd --version
test "$(readlink -f /usr/bin/thelooper-gui)" = /usr/lib/thelooper/thelooper-gui
test -x /usr/bin/thelooper-gui
test -s /usr/share/applications/thelooper.desktop
test -s /usr/share/icons/hicolor/128x128/apps/thelooper.png
ldd /usr/bin/thelooper-gui > /tmp/links
cat /tmp/links
if grep -F 'not found' /tmp/links; then exit 1; fi
for name in pkexec tor curl systemctl nft conntrack; do command -v "$name"; done
test -s /usr/share/tor/geoip
test -s /usr/share/tor/geoip6
test "$(id -u "$owner")" -gt 0
test ! -e /etc/systemd/system/thelooperd.service
"${remove[@]}"
test ! -e /usr/lib/thelooper/thelooperd
test ! -L /usr/bin/thelooper-gui
test ! -e /usr/bin/thelooper
