#!/usr/bin/env bash
# Exercise the packaged window under its own X server, with simulated routing.
set -euo pipefail
if [[ ${1:-} != --virtual-display ]]; then
    exec xvfb-run -a -s '-screen 0 1024x768x24' dbus-run-session --config-file="$(dirname "$0")/test-bus.conf" -- bash "$0" --virtual-display
fi
unset WAYLAND_DISPLAY
app=${XDG_DATA_HOME:-$HOME/.local/share}/thelooper/thelooper-gui
"$app" --demo &
gui=$!
trap 'kill "$gui" 2>/dev/null || true' EXIT
window=$(timeout 12 xdotool search --sync --onlyvisible --pid "$gui" --name TheLooper | head -1)
tap() {
    xdotool mousemove --window "$window" "$1" "$2" click 1
    xdotool mousemove --window "$window" 2 2
    sleep 0.3
}
expect_text() {
    local output
    output=$(ffmpeg -loglevel error -f x11grab -draw_mouse 0 -window_id "$window" -i "$DISPLAY" \
        -frames:v 1 -vf 'scale=iw*2:ih*2' -f image2pipe -vcodec png - | tesseract stdin stdout -l "${OCR_LANG:-eng}" --psm 6)
    if ! grep -Fqi "$1" <<<"$output"; then
        echo "Expected '$1' in the window; found: $output" >&2
        exit 1
    fi
    echo "Checked: $1"
}
# The demo automatically connects, then simulates a new circuit on country change.
sleep 6
expect_text 'Tor verified'
tap 390 182
expect_text 'United Kingdom'
tap 312 109
sleep 5
expect_text 'Germany'
tap 100 243
expect_text 'Activity log'
tap 72 202
expect_text 'Activity log'
tap 30 25
tap 393 202
expect_text 'Address history'
tap 30 25
tap 30 25
tap 460 24
expect_text 'Settings'
tap 30 25
tap 405 103
sleep 1
xdotool windowsize "$window" 390 310
sleep 0.3
expect_text 'Tor is off'
