#!/usr/bin/env bash
set -euo pipefail
mkdir -p "${1:?Provide a temporary tools directory}"
cd "$1"
curl -fsSL --retry 3 -o nfpm.tar.gz https://github.com/goreleaser/nfpm/releases/download/v2.49.2/nfpm_2.49.2_Linux_x86_64.tar.gz
curl -fsSL --retry 3 -o runtime https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64
sha256sum -c <<'EOF'
494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15  nfpm.tar.gz
2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d  runtime
EOF
tar xzf nfpm.tar.gz nfpm
