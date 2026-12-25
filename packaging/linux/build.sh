#!/usr/bin/env bash
# Build from the workspace root. Tools are pinned by tools.sh, or can be supplied locally.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $(uname -m) == x86_64 ]]
bin=${1:-target/release}
out=${2:-target/installers/linux}
mkdir -p "$out"
out=$(realpath "$out")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
APPDIR=$tmp/TheLooper.AppDir
VERSION=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' Cargo.toml)
export APPDIR VERSION
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
lib=$APPDIR/usr/lib/thelooper
mkdir -p "$lib" "$APPDIR/usr/bin"
install -s -m755 "$bin/thelooperd" "$bin/thelooper-gui" "$lib/"
install -s -m755 "$bin/thelooper" "$APPDIR/usr/bin/"
install -Dm644 packaging/linux/thelooper.desktop "$APPDIR/usr/share/applications/thelooper.desktop"
desktop-file-validate "$APPDIR/usr/share/applications/thelooper.desktop"
for n in 16 22 24 32 48 64 128 256; do
    install -Dm644 "packaging/thelooper-$n.png" "$APPDIR/usr/share/icons/hicolor/${n}x${n}/apps/thelooper.png"
done
install -Dm644 packaging/thelooper.svg "$APPDIR/usr/share/icons/hicolor/scalable/apps/thelooper.svg"
# shellcheck disable=SC2016
envsubst '${APPDIR} ${VERSION}' < packaging/linux/nfpm.yaml > "$tmp/nfpm.yaml"
for type in deb rpm archlinux; do
    nfpm package -f "$tmp/nfpm.yaml" -p "$type" -t "$out/"
done
install -m755 packaging/linux/AppRun "$APPDIR/AppRun"
cp packaging/linux/thelooper.desktop "$APPDIR/"
cp packaging/thelooper-256.png "$APPDIR/thelooper.png"
ln -s thelooper.png "$APPDIR/.DirIcon"
mkdir -p "$lib/libs"
# Keep libc, graphics drivers and the system package manager on the host.
ldd "$lib/thelooper-gui" > "$tmp/links"
if grep -F 'not found' "$tmp/links"; then exit 1; fi
while read -r soname path; do
    install -m644 "$path" "$lib/libs/$soname"
    # Preserve the notices for the display libraries bundled by the Ubuntu builder.
    if command -v dpkg-query >/dev/null; then
        package=$(dpkg-query -S "$(realpath "$path")" | cut -d: -f1)
        install -Dm644 "/usr/share/doc/$package/copyright" "$APPDIR/usr/share/doc/$package/copyright"
    fi
done < <(awk '/lib(xcb|xkbcommon|Xau|Xdmcp|bsd|md)/ && $2=="=>" {print $1,$3}' "$tmp/links")
image=$out/TheLooper-$VERSION-x86_64.AppImage
cp "${APPIMAGE_RUNTIME:?Set APPIMAGE_RUNTIME to the checked type 2 runtime}" "$image"
mksquashfs "$APPDIR" "$tmp/payload" -comp gzip -all-root -noappend -no-progress -processors 2
cat "$tmp/payload" >> "$image"
chmod +x "$image"
cd "$tmp"
"$image" --appimage-extract >/dev/null
test -x squashfs-root/AppRun
test -s squashfs-root/thelooper.png
squashfs-root/usr/lib/thelooper/thelooperd --version
squashfs-root/usr/bin/thelooper --version
cd "$out"
sha256sum ./*.deb ./*.rpm ./*.pkg.tar.zst ./*.AppImage > SHA256SUMS
sha256sum -c SHA256SUMS
