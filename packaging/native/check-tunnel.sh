#!/usr/bin/env bash
# Developer-only smoke test for the portable routing engine on Linux. Test
# inside a disposable network namespace; never modify the desktop's routes.
set -euo pipefail
if [[ ${1:-} == --isolated ]]; then
    [[ $(readlink /proc/self/ns/net) != "$THELOOPER_OUTER_NETNS" && $(id -u) == 0 ]]
    echo $$ > "$2/pid"
    read -r -N1 _ < "$2/ready"
    mount -t tmpfs tmpfs /run
    echo 'nameserver 10.0.2.3' >/run/resolv.conf
    mount --bind /run/resolv.conf /etc/resolv.conf
    export TMPDIR=/run
    exec "$3" --ignored isolated_tun_smoke --nocapture
fi
[[ $EUID != 0 && $(uname) == Linux ]]
command -v slirp4netns >/dev/null
bundle=$(realpath "${1:?Pass the directory containing tor/tor, data/geoip, data/geoip6 and sing-box}")
[[ -x $bundle/tor/tor && -x $bundle/sing-box && -s $bundle/data/geoip && -s $bundle/data/geoip6 ]]
export THELOOPER_TEST_BUNDLE=$bundle
THELOOPER_OUTER_NETNS=$(readlink /proc/self/ns/net)
export THELOOPER_OUTER_NETNS
test_bin=$(cargo test --locked -p thelooper-service --no-run --message-format=json |
    python3 -c 'import json,sys
print(next(obj["executable"] for obj in map(json.loads,sys.stdin) if obj.get("executable") and obj["target"]["name"]=="thelooper-service"))')
tmp=$(mktemp -d)
cleanup() {
    if [[ -n ${net:-} ]]; then kill "$net" 2>/dev/null || true; fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
mkfifo "$tmp/pid" "$tmp/ready"
unshare --map-auto --map-root-user --mount --net --propagation private bash "$0" --isolated "$tmp" "$test_bin" &
child=$!
pid=$(timeout 10 cat "$tmp/pid")
[[ $pid == "$child" ]]
slirp4netns --disable-host-loopback --configure --ready-fd 3 "$pid" tap0 3>"$tmp/ready" &
net=$!
wait "$child"
