"""Stage the native runtime at build time. Requires Python 3.11.4+ and Go 1.26+.

Build the official sing-box release from source: upstream's prebuilt Darwin
1.14.11 binaries specify macOS 26, but TheLooper supports macOS 14. The pure
Go build also avoids shipping the optional Cronet runtime. No target binaries
are run here. Add the GUI and service executables separately after staging.
"""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile


TOR = '16.0.4'
# https://dist.torproject.org/torbrowser/16.0.4/sha256sums-signed-build.txt
TOR_SHA256 = {
    'macos-aarch64': 'cad68d130daeaa24a10a6dd3c42174f5c20cbc0a91e84a9e0a88422fafebf0c8',
    'macos-x86_64': 'ef8d2b4e251b4649816caccac4b1006c0b44aa1d61ee7f08f3e10bb7724a6fd0',
    'windows-x86_64': 'a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9',
}
SING = '1.14.11'
SING_SOURCE = f'https://codeload.github.com/SagerNet/sing-box/tar.gz/refs/tags/v{SING}'
SING_SHA256 = '908c737fe93e1c30c68ab3603cb0967db2b29f87027c072ca5fc26ca607336be'
WINTUN = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
WINTUN_SHA256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
GPL = 'https://raw.githubusercontent.com/spdx/license-list-data/v3.27.0/text/GPL-3.0-or-later.txt'
GPL_SHA256 = 'fb981668c18a279e285fc4d83fba1e836cc84dd4daa73c9697d3cfd2d8aca6e0'


def download(url, expected, dest):
    digest = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=90) as response, dest.open('xb') as out:
        while chunk := response.read(1024 * 1024):
            digest.update(chunk)
            out.write(chunk)
    if digest.hexdigest() != expected:
        dest.unlink()
        raise ValueError(f'SHA-256 mismatch for {url}: expected {expected}, got {digest.hexdigest()}')


def unpack_tor(bundle, service, windows):
    # Allowlist only the files needed for vanilla Tor. The macOS executable
    # loads @executable_path/libevent-2.1.7.dylib; Windows uses system DLLs.
    binary = 'tor/tor.exe' if windows else 'tor/tor'
    files = [binary, 'data/geoip', 'data/geoip6', 'docs/tor.txt',
             'docs/libevent.txt', 'docs/openssl.txt',
             'docs/zlib.txt' if windows else 'tor/libevent-2.1.7.dylib']
    with tarfile.open(bundle, 'r:gz') as archive:
        for name in files:
            try:
                member = archive.getmember(name)
            except KeyError:
                raise ValueError(f'Missing Tor bundle member: {name}') from None
            if not member.isfile() or not member.size:
                raise ValueError(f'Invalid Tor bundle member: {name}')
            dest = service / name.replace('docs/', 'licenses/')
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as src, dest.open('xb') as out:
                shutil.copyfileobj(src, out)
    (service / binary).chmod(0o755)


def check_wintun(binary, wintun, license_file):
    # sing-tun embeds the signed DLL in the executable via go:embed.
    with zipfile.ZipFile(wintun) as archive:
        if binary and archive.read('wintun/bin/amd64/wintun.dll') not in binary.read_bytes():
            raise ValueError('Missing or mismatched embedded Wintun 0.14.1 (amd64)')
        license_file.write_bytes(archive.read('wintun/LICENSE.txt'))


def include_modules(cache, sources, licenses):
    # Save exactly this build's downloaded Go module archives in the layout
    # accepted by GOPROXY=file://. The pinned upstream go.sum authenticates them.
    with zipfile.ZipFile(sources / 'modules.zip', 'x') as bundle, \
            (licenses / 'go-modules.txt').open('xb') as notices:
        for path in sorted(cache.rglob('*')):
            if path.suffix in ('.info', '.mod', '.zip'):
                bundle.write(path, path.relative_to(cache))
            if path.suffix == '.zip':
                with zipfile.ZipFile(path) as module:
                    for name in module.namelist():
                        if name.rsplit('/', 1)[-1].lower().startswith(('license', 'notice', 'copying')):
                            notices.write(f'\n\n{name}\n\n'.encode() + module.read(name))
        if not notices.tell():
            raise ValueError('Missing Go module sources or notices')


def build_sing_box(work, source, service, target):
    with tarfile.open(source, 'r:gz') as archive:
        archive.extractall(work, filter='data')
    root = work / f'sing-box-{SING}'
    windows = target.startswith('windows-')
    goos = 'windows' if windows else 'darwin'
    arch = 'arm64' if target.endswith('aarch64') else 'amd64'
    binary = service / ('sing-box.exe' if windows else 'sing-box')
    modules = work / 'modules'
    env = dict(os.environ, GOOS=goos, GOARCH=arch, CGO_ENABLED='0', GOENV='off',
               GOFLAGS='', GOWORK='off', GOTOOLCHAIN='local', GOPROXY='https://proxy.golang.org',
               GOMODCACHE=str(modules), GOCACHE=str(work / 'cache'))
    flags = ['-buildvcs=false', '-mod=readonly', '-modcacherw', '-trimpath', '-tags=with_gvisor',
             f'-ldflags=-s -w -X github.com/sagernet/sing-box/constant.Version={SING}']
    sums = (root / 'go.sum').read_bytes()
    subprocess.run(['go', 'build', *flags, '-o', binary, './cmd/sing-box'],
                   cwd=root, env=env, check=True)
    if sums != (root / 'go.sum').read_bytes():
        raise ValueError('Build required dependencies outside pinned go.sum')
    licenses = service / 'licenses'
    shutil.copyfile(root / 'LICENSE', licenses / 'sing-box.txt')
    goroot, version = subprocess.check_output(['go', 'env', 'GOROOT', 'GOVERSION'],
                                               cwd=root, env=env, text=True).splitlines()
    go_license = Path(goroot) / 'LICENSE'
    if not go_license.is_file():  # Arch separates the license from GOROOT.
        go_license = Path('/usr/share/licenses/go/LICENSE')
    shutil.copyfile(go_license, licenses / 'go.txt')
    include_modules(modules / 'cache/download', source.parent, licenses)
    # The module sources include Wintun for all targets. Only Windows links it.
    check_wintun(binary if windows else None, work / 'wintun.zip', licenses / 'wintun.txt')
    (source.parent / 'README.txt').write_text(f'''Tor Expert Bundle {TOR} ({target})
https://dist.torproject.org/torbrowser/{TOR}/
GeoIP: IPFire Location, CC BY-SA 4.0, converted by Tor. See the data file headers.
https://location.ipfire.org/  https://creativecommons.org/licenses/by-sa/4.0/

sing-box {SING}, GPL-3.0-or-later, built from the unmodified upstream source:
{SING_SOURCE}
SHA-256: {SING_SHA256}
Extract {source.name}. Extract modules.zip to a separate folder.
In the sing-box-{SING} directory with {version}, set these environment variables:
  GOPROXY=file:///absolute/path/to/extracted/modules (folder containing github.com)
  GOOS={goos} GOARCH={arch} CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
Build with:
  go build {' '.join(flags[:-1])} "{flags[-1]}" ./cmd/sing-box
The Windows executable embeds Wintun 0.14.1 (https://www.wintun.net/).
See the adjacent licenses directory for redistribution terms and notices.
''', encoding='utf-8')


def stage_runtime(target, stage):
    for path in (stage / 'service', stage / 'sources'):
        if path.exists() or path.is_symlink():
            raise FileExistsError(f'Use a clean runtime stage: {path} already exists')
    tor_url = f'https://dist.torproject.org/torbrowser/{TOR}/tor-expert-bundle-{target}-{TOR}.tar.gz'
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        service = work / 'service'
        sources = work / 'sources'
        sources.mkdir()
        source = sources / f'sing-box-{SING}.tar.gz'
        download(tor_url, TOR_SHA256[target], work / 'tor.tar.gz')
        download(SING_SOURCE, SING_SHA256, source)
        download(WINTUN, WINTUN_SHA256, work / 'wintun.zip')
        unpack_tor(work / 'tor.tar.gz', service, target.startswith('windows-'))
        download(GPL, GPL_SHA256, service / 'licenses/GPL-3.0.txt')
        build_sing_box(work, source, service, target)
        stage.mkdir(parents=True, exist_ok=True)
        shutil.copytree(sources, stage / 'sources')
        shutil.copytree(service, stage / 'service')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', required=True, choices=TOR_SHA256)
    parser.add_argument('--stage', required=True, type=Path)
    args = parser.parse_args()
    stage_runtime(args.target, args.stage)
