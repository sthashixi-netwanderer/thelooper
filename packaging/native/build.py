"""Build an unsigned installer on the matching native runner (Python 3.11+)."""

import argparse
from pathlib import Path
import platform
import plistlib
import shutil
import struct
import subprocess
import tempfile
import tomllib
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
MAC = HERE / 'macos'
APP = Path('Applications/TheLooper.app')
LABEL = 'org.thelooper.service'
HELPER = Path('Library/PrivilegedHelperTools') / LABEL
PACKAGE = 'org.thelooper.installer'


def check_pe(path):
    with path.open('rb') as stream:
        header = stream.read(64)
        if len(header) == 64 and header[:2] == b'MZ':
            stream.seek(int.from_bytes(header[60:64], 'little'))
            if stream.read(6) == b'PE\0\0\x64\x86':
                return
    raise ValueError(f'Expected x64 PE binary: {path}')


def validate(stage, system, arch):
    windows = system == 'windows'
    if (system, arch) not in {('windows', 'x86_64'), ('darwin', 'arm64'), ('darwin', 'x86_64')}:
        raise ValueError(f'Unsupported native installer target: {system} {arch}')
    service = stage / 'service'
    suffix = '.exe' if windows else ''
    binaries = [stage / (name + suffix) for name in (
        'thelooper-gui', 'service/thelooper-service', 'service/tor/tor', 'service/sing-box')]
    for path in [*binaries, service / 'data/geoip', service / 'data/geoip6']:
        if not path.is_file() or not path.stat().st_size:
            raise ValueError(f'Missing or empty installer input: {path}')
    for path in stage.rglob('*'):
        if path.is_symlink():
            raise ValueError(f'Provide a self-contained stage without symlinks: {path}')
        if path.parent == service and path.name.lower() in ('owner', 'owner.pending', 'owner.previous'):
            raise ValueError('Only the installer can supply the service owner')
        if path.parent == service and path.name.lower() in {
                'state', 'settings.json', 'settings.tmp', 'control.cookie', 'control.port',
                'torrc', 'tunnel.json'}:
            raise ValueError(f'Refusing to package private service state: {path}')
    for path in service.rglob('*'):
        if path.suffix.lower() in ('.exe', '.dll', '.dylib') and path.is_file():
            binaries.append(path)
    for path in sorted(set(binaries)):
        if windows:
            check_pe(path)
        elif subprocess.run(['lipo', path, '-verify_arch', arch]).returncode:
            raise ValueError(f'Expected {arch} Mach-O binary: {path}')


def logo(size):
    return HERE.parent / f'thelooper-{size}.png'


def write_ico(destination):
    # Windows 11 accepts the original RGBA PNGs directly in ICO entries.
    images = [(n, logo(n).read_bytes()) for n in (16, 24, 32, 48, 64, 128, 256)]
    with destination.open('wb') as out:
        out.write(struct.pack('<HHH', 0, 1, len(images)))
        offset = 6 + 16 * len(images)
        for size, png in images:
            side = size % 256
            out.write(struct.pack('<BBBBHHII', side, side, 0, 0, 1, 32, len(png), offset))
            offset += len(png)
        for _, png in images:
            out.write(png)


def public_files(stage, directory):
    directory.mkdir(parents=True, exist_ok=True)
    for path in [stage / 'sources', *(stage / 'service').iterdir()]:
        if not path.name.lower().startswith(('sources', 'license', 'notice', 'copying')):
            continue
        if path.is_dir():
            shutil.copytree(path, directory / path.name)
        elif path.is_file():
            shutil.copyfile(path, directory / path.name)


def windows_package(stage, work, output, version, arch):
    public_files(stage, work / 'public')
    write_ico(work / 'public/TheLooper.ico')
    compiler = shutil.which('ISCC.exe') or r'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
    name = f'TheLooper-{version}-windows-{arch}-unsigned'
    subprocess.run([compiler, f'/DStage={stage}', f'/DPublicDir={work / "public"}',
                    f'/DAppVersion={version}', f'/O{output}', f'/F{name}', HERE / 'windows.iss'],
                   check=True)
    return output / (name + '.exe')


def mac_payload(stage, root, version):
    contents = root / APP / 'Contents'
    (contents / 'MacOS').mkdir(parents=True)
    gui = 'thelooper-gui'
    shutil.copyfile(stage / gui, contents / 'MacOS' / gui)
    public_files(stage, contents / 'Resources')
    shutil.copyfile(MAC / 'uninstall.applescript', contents / 'Resources/Uninstall TheLooper.applescript')
    (contents / 'Info.plist').write_bytes(plistlib.dumps({
        'CFBundleName': 'TheLooper', 'CFBundlePackageType': 'APPL',
        'CFBundleIdentifier': 'org.thelooper.gui', 'CFBundleExecutable': gui,
        'CFBundleVersion': version, 'CFBundleShortVersionString': version,
        'CFBundleIconFile': 'TheLooper.icns', 'LSMinimumSystemVersion': '14.0',
        'NSHighResolutionCapable': True,
    }))
    helper = root / HELPER
    shutil.copytree(stage / 'service', helper)
    daemon = root / 'Library/LaunchDaemons' / (LABEL + '.plist')
    daemon.parent.mkdir()
    daemon.write_bytes(plistlib.dumps({
        'Label': LABEL, 'ProgramArguments': ['/' + (HELPER / 'thelooper-service').as_posix()],
        'WorkingDirectory': '/' + HELPER.as_posix(), 'UserName': 'root', 'Umask': 0o077,
        'RunAtLoad': True, 'KeepAlive': True, 'ExitTimeOut': 60,
    }))
    support = root / 'Library/Application Support/TheLooper'
    support.mkdir(parents=True)
    for script in ('uninstall', 'stop-service'):
        shutil.copyfile(MAC / script, support / script)
    # Normalize permissions independently of the runner's umask and archive extraction.
    for path in root.rglob('*'):
        path.chmod(0o755 if path.is_dir() else 0o644)
    helper.chmod(0o700)
    for exe in (contents / 'MacOS' / gui, helper / 'thelooper-service', helper / 'tor/tor',
                helper / 'sing-box', support / 'uninstall', support / 'stop-service'):
        exe.chmod(0o755)


def mac_icon(work, resources):
    iconset = work / 'TheLooper.iconset'
    iconset.mkdir()
    for size in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            pixels = size * scale
            suffix = '@2x' if scale == 2 else ''
            target = iconset / f'icon_{size}x{size}{suffix}.png'
            if pixels <= 256:
                shutil.copyfile(logo(pixels), target)
            else:
                subprocess.run(['sips', '-z', str(pixels), str(pixels), logo(256), '--out', target],
                               check=True)
    subprocess.run(['iconutil', '-c', 'icns', iconset, '-o', resources / 'TheLooper.icns'],
                   check=True)


def mac_components(analyzed):
    # osacompile's applet may be an ordinary payload directory. Declaring
    # a bundle that pkgbuild did not recognize makes package creation fail.
    if not any(c['RootRelativeBundlePath'] == APP.as_posix() for c in analyzed):
        raise ValueError('pkgbuild did not recognize TheLooper.app')
    for entry in analyzed:
        entry.update(BundleIsRelocatable=False, BundleOverwriteAction='upgrade')
    return analyzed


def mac_package(stage, work, output, version, arch):
    root = work / 'payload'
    mac_payload(stage, root, version)
    mac_icon(work, root / APP / 'Contents/Resources')
    remover = 'Library/Application Support/TheLooper/Uninstall TheLooper.app'
    subprocess.run(['osacompile', '-o', root / remover, MAC / 'uninstall.applescript'], check=True)
    scripts = work / 'scripts'
    scripts.mkdir()
    for name in ('preinstall', 'postinstall', 'console-owner', 'stop-service'):
        shutil.copyfile(MAC / name, scripts / name).chmod(0o755)
    components = work / 'components.plist'
    subprocess.run(['pkgbuild', '--analyze', '--root', root, components], check=True)
    components.write_bytes(plistlib.dumps(mac_components(plistlib.loads(components.read_bytes()))))
    pkg = work / 'TheLooper.pkg'
    subprocess.run(['pkgbuild', '--identifier', PACKAGE, '--version', version,
                    '--root', root, '--install-location', '/', '--ownership', 'recommended',
                    '--scripts', scripts, '--component-plist', components, pkg], check=True)
    distribution = ET.Element('installer-gui-script', minSpecVersion='2')
    ET.SubElement(distribution, 'title').text = 'TheLooper (unsigned test build)'
    ET.SubElement(distribution, 'options', customize='never', hostArchitectures=arch)
    ET.SubElement(distribution, 'domains', enable_localSystem='true', enable_anywhere='false',
                  enable_currentUserHome='false')
    allowed = ET.SubElement(ET.SubElement(distribution, 'volume-check'), 'allowed-os-versions')
    ET.SubElement(allowed, 'os-version', min='14.0')
    ET.SubElement(ET.SubElement(distribution, 'choices-outline'), 'line', choice='app')
    choice = ET.SubElement(distribution, 'choice', id='app', visible='false')
    ET.SubElement(choice, 'pkg-ref', id=PACKAGE)
    ET.SubElement(distribution, 'pkg-ref', id=PACKAGE, version=version).text = pkg.name
    xml = work / 'Distribution.xml'
    ET.ElementTree(distribution).write(xml, encoding='utf-8', xml_declaration=True)
    artifact = output / f'TheLooper-{version}-macos-{arch}-unsigned.pkg'
    subprocess.run(['productbuild', '--distribution', xml, '--package-path', work, artifact],
                   check=True)
    expanded = work / 'expanded'
    subprocess.run(['pkgutil', '--expand-full', artifact, expanded], check=True)
    payload, = (p for p in expanded.rglob('Payload') if (p / APP).is_dir())
    for relative in (APP / 'Contents/MacOS/thelooper-gui', Path(remover) / 'Contents/MacOS/applet',
                     HELPER / 'thelooper-service', HELPER / 'tor/tor', HELPER / 'sing-box',
                     HELPER / 'data/geoip', HELPER / 'data/geoip6',
                     Path('Library/LaunchDaemons') / (LABEL + '.plist')):
        if not (payload / relative).is_file() or not (payload / relative).stat().st_size:
            raise ValueError(f'Installer payload missing {relative}')
    return artifact


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    stage, output = args.stage.resolve(), args.output.resolve()
    system = platform.system().lower()
    arch = platform.machine().lower().replace('amd64', 'x86_64')
    validate(stage, system, arch)
    version = tomllib.loads((HERE.parents[1] / 'Cargo.toml').read_text(encoding='utf-8'))[
        'workspace']['package']['version']
    output.mkdir(parents=True, exist_ok=True)
    build = windows_package if system == 'windows' else mac_package
    with tempfile.TemporaryDirectory() as temp:
        artifact = build(stage, Path(temp), output, version, arch)
        if not artifact.is_file() or not artifact.stat().st_size:
            raise RuntimeError(f'No installer produced: {artifact}')
        print(artifact)


if __name__ == '__main__':
    main()
