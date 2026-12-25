"""Build and validate an unsigned package on a matching native machine."""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

import build

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TARGETS = ('windows-x86_64', 'macos-x86_64', 'macos-aarch64')


def check_host(target, system, machine):
    os_name = {'Darwin': 'macos', 'Windows': 'windows'}.get(system)
    arch = machine.lower().replace('arm64', 'aarch64').replace('amd64', 'x86_64')
    if target not in TARGETS or f'{os_name}-{arch}' != target:
        raise ValueError(f'{target} requires a matching native builder, got {system} {machine}')


def icon_script(work):
    build.write_ico(work / 'TheLooper.ico')
    rc = work / 'app.rc'
    rc.write_text('1 ICON "TheLooper.ico"\n', encoding='ascii')
    return rc


def resource_compiler():
    if compiler := shutil.which('rc.exe'):
        return compiler
    sdk = Path(os.environ['ProgramFiles(x86)']) / 'Windows Kits/10/bin'
    return sorted(sdk.glob('10.*/x64/rc.exe'))[-1]


def package(target, work, output):
    check_host(target, platform.system(), platform.machine())
    windows = target.startswith('windows')
    suffix = '.exe' if windows else ''
    stage = work / 'stage'
    service = stage / 'service'
    env = os.environ.copy()
    if not windows:
        env['MACOSX_DEPLOYMENT_TARGET'] = '14.0'
    out = Path(env.get('CARGO_TARGET_DIR', ROOT / 'target'))
    env['CARGO_TARGET_DIR'] = str(out.resolve())

    def run(*args, cwd=ROOT):
        subprocess.run(args, cwd=cwd, env=env, check=True)

    run(sys.executable, '-B', HERE / 'runtime.py', '--target', target, '--stage', stage)
    run('cargo', 'build', '--locked', '--release', '-p', 'thelooper-service')
    gui = ['cargo', 'rustc', '--release', '--locked', '-p', 'thelooper-gui', '--bin', 'thelooper-gui']
    if windows:
        resource = work / 'app.res'
        run(resource_compiler(), '/fo', resource, icon_script(work), cwd=work)
        gui.extend(['--', '-C', f'link-arg={resource}'])
    run(*gui)
    for dest, name in ((stage, 'thelooper-gui'), (service, 'thelooper-service')):
        shutil.copy2(out / 'release' / (name + suffix), dest)
    build.validate(stage, platform.system().lower(), platform.machine().lower().replace('amd64', 'x86_64'))
    # Use both shipped executables' parsers. Do not activate a TUN or install anything.
    run(service / ('thelooper-service' + suffix), '--check-bundle')
    run(sys.executable, '-B', HERE / 'build.py', '--stage', stage, '--output', output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=TARGETS, required=True)
    parser.add_argument('--output', type=Path, default=ROOT / 'target/installers')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='thelooper-') as temp:
        package(args.target, Path(temp), args.output.resolve())
