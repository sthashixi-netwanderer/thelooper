#!/usr/bin/env bash
# Build and stage a local desktop bundle. System installation happens via
# the native polkit dialog when the user launches the GUI.
set -euo pipefail
cd "$(dirname "$0")/.."
if (( EUID == 0 )); then
    echo 'Build the desktop bundle as your regular user.' >&2
    exit 1
fi
profile=${1:-debug}
case $profile in
    debug) flags=() ;;
    release) flags=(--release) ;;
    *) echo 'Usage: packaging/install-desktop.sh [debug|release]' >&2; exit 2 ;;
esac
cargo build --locked --workspace "${flags[@]}"
base=${XDG_DATA_HOME:-$HOME/.local/share}
bundle=$base/thelooper
menu=$base/applications
mkdir -p "$bundle" "$menu"
chmod 700 "$bundle"
tmp=$(mktemp -d "$bundle/.stage.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
for bin in thelooperd thelooper thelooper-gui; do
    install -s -m755 "${CARGO_TARGET_DIR:-target}/$profile/$bin" "$tmp/$bin"
done
cat > "$tmp/thelooper.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=TheLooper
Comment=Route system traffic through Tor and verify the exit IP
Exec="$bundle/thelooper-gui"
Icon=thelooper
StartupWMClass=thelooper
Terminal=false
Categories=Network;
Keywords=Tor;IP;Privacy;
EOF
if command -v desktop-file-validate >/dev/null; then
    desktop-file-validate "$tmp/thelooper.desktop"
fi
mv -f "$tmp/thelooperd" "$tmp/thelooper" "$tmp/thelooper-gui" "$bundle/"
install -m644 packaging/thelooper.svg "$bundle/thelooper.svg"
icons=$base/icons/hicolor
for n in 16 22 24 32 48 64 128 256; do
    install -Dm644 "packaging/thelooper-$n.png" "$icons/${n}x${n}/apps/thelooper.png"
done
install -Dm644 packaging/thelooper.svg "$icons/scalable/apps/thelooper.svg"
if command -v gtk-update-icon-cache >/dev/null; then
    gtk-update-icon-cache --force --ignore-theme-index "$icons"
fi
install -m644 "$tmp/thelooper.desktop" "$menu/thelooper.desktop"
echo "Installed TheLooper at $bundle/thelooper-gui"
