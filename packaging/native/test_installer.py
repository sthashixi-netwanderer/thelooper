"""Offline installer tests: python -B -m unittest discover -s packaging/native."""

from pathlib import Path
import os
import plistlib
import runpy
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.stage = self.base / 'input stage'
        self.service = self.stage / 'service'
        for leaf in ('data/geoip', 'data/geoip6', 'licenses/Tor.txt'):
            path = self.service / leaf
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'fixture')

    def builder(self):
        self.assertTrue((HERE / 'build.py').is_file(), 'installer builder missing')
        return runpy.run_path(str(HERE / 'build.py'))

    def binaries(self, suffix=''):
        for name in ('thelooper-gui', 'service/thelooper-service', 'service/tor/tor',
                     'service/sing-box'):
            path = self.stage / (name + suffix)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'MZ' + bytes(58) + struct.pack('<I', 64) + b'PE\0\0\x64\x86')

    def test_mac_uses_only_components_recognized_by_pkgbuild(self):
        builder = self.builder()
        analyzed = [{'RootRelativeBundlePath': 'Applications/TheLooper.app',
                     'BundleIsRelocatable': True}]
        result = builder['mac_components'](analyzed)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['RootRelativeBundlePath'], 'Applications/TheLooper.app')
        self.assertFalse(result[0]['BundleIsRelocatable'])
        with self.assertRaises(ValueError):
            builder['mac_components']([])

    def test_windows_rejects_mixed_arch_and_missing_data(self):
        validate = self.builder()['validate']
        self.binaries('.exe')
        validate(self.stage, 'windows', 'x86_64')
        (self.service / 'data/geoip6').unlink()
        with self.assertRaisesRegex(ValueError, 'geoip6'):
            validate(self.stage, 'windows', 'x86_64')
        (self.service / 'data/geoip6').write_bytes(b'data')
        (self.service / 'tor/arm.dll').write_bytes(b'MZ' + bytes(58) + struct.pack('<I', 64)
                                                  + b'PE\0\0\x64\xaa')
        with self.assertRaisesRegex(ValueError, 'arm.dll'):
            validate(self.stage, 'windows', 'x86_64')

    def test_stage_cannot_supply_owner(self):
        self.binaries('.exe')
        for name in ['Owner', 'owner.previous', 'owner.pending']:
            owner = self.service / name
            owner.write_bytes(b'0')
            with self.assertRaisesRegex(ValueError, '(?i)owner'):
                self.builder()['validate'](self.stage, 'windows', 'x86_64')
            owner.unlink()

    @unittest.skipIf(os.name == 'nt', 'POSIX shell')
    def test_postinstall_keeps_previous_owner_on_failure(self):
        # Exercise the installer against a private directory and a fake launchd.
        # Do not invoke any real ownership, permission or service operations.
        script = (HERE / 'macos/postinstall').read_text().replace(
            'service=/Library/PrivilegedHelperTools/org.thelooper.service', 'service="$PWD/service"')
        self.assertNotIn('/Library/PrivilegedHelperTools', script)
        stub = '''
chown() { :; }
chmod() { :; }
launchctl() {
    if [ "$1" = bootstrap ]; then
        cat "$service/owner" >> "$PWD/attempts"
        [ "$FAIL" != bootstrap ] || [ "$(cat "$service/owner")" = 501 ]
    fi
}
'''
        resolver = self.base / 'console-owner'
        resolver.write_text('#!/bin/sh\nprintf %s "$CONSOLE"\n')
        resolver.chmod(0o755)
        service = self.base / 'service'
        service.mkdir()
        for console, fail, expected, attempts in [('503', '', '501', '501'),
                                                  ('502', 'bootstrap', '501', '502501'),
                                                  ('502', '', '502', '502')]:
            (service / 'owner').write_text('501')
            (service / 'owner.pending').write_text('502')
            (self.base / 'attempts').write_text('')
            result = subprocess.run(['sh', '-c', stub + script, './postinstall', 'pkg', '/', '/'],
                                    cwd=self.base, capture_output=True, env={'CONSOLE':console, 'FAIL':fail})
            self.assertEqual(result.returncode == 0, expected == '502', result.stderr)
            self.assertEqual((service / 'owner').read_text(), expected)
            self.assertEqual((self.base / 'attempts').read_text(), attempts)

    @unittest.skipUnless(os.name != 'nt' and (shutil.which('lipo') or shutil.which('llvm-lipo')),
                         'requires lipo')
    def test_arm64_package_rejects_intel_dylib(self):
        validate = self.builder()['validate']
        self.binaries()
        for path in self.stage.rglob('*'):
            if path.is_file() and path.read_bytes().startswith(b'MZ'):
                path.write_bytes(struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, 0, 0, 0, 0))
        if not shutil.which('lipo'):
            (self.base / 'lipo').symlink_to(shutil.which('llvm-lipo'))
        with patch.dict(os.environ, PATH=str(self.base) + os.pathsep + os.environ['PATH']):
            validate(self.stage, 'darwin', 'arm64')
            dylib = self.service / 'tor/intel.dylib'
            dylib.write_bytes(struct.pack('<8I', 0xfeedfacf, 0x1000007, 3, 6, 1, 40, 0, 0)
                              + struct.pack('<6I16s', 13, 40, 24, 0, 0, 0, b'intel.dylib'))
            subprocess.run(['lipo', dylib, '-verify_arch', 'x86_64'], check=True)
            with self.assertRaisesRegex(ValueError, 'intel.dylib'):
                validate(self.stage, 'darwin', 'arm64')

    def test_ico_offsets_and_actual_png_sizes(self):
        icon = self.base / 'icon.ico'
        self.builder()['write_ico'](icon)
        data = icon.read_bytes()
        reserved, kind, count = struct.unpack_from('<HHH', data)
        self.assertEqual((reserved, kind), (0, 1))
        sizes = set()
        for i in range(count):
            w, h, _, _, _, _, length, offset = struct.unpack_from('<BBBBHHII', data, 6 + i * 16)
            png = data[offset:offset + length]
            self.assertEqual(png[:8], b'\x89PNG\r\n\x1a\n')
            self.assertEqual(struct.unpack_from('>II', png, 16), (w or 256, h or 256))
            self.assertEqual(len(png), length)
            sizes.add(w or 256)
        self.assertTrue({16, 32, 48, 256} <= sizes)

    @unittest.skipUnless(os.name == 'nt', 'Inno Setup on Windows')
    def test_compiles_windows_installer_without_optional_sources(self):
        self.binaries('.exe')
        work = self.base / 'build files'
        work.mkdir()
        path = self.builder()['windows_package'](self.stage, work, self.base, '1.2.3', 'x86_64')
        self.assertTrue(path.read_bytes().startswith(b'MZ'))

    @unittest.skipIf(os.name == 'nt', 'POSIX shell')
    def test_preinstall_exits_before_stop_without_console(self):
        # Keep all privileged operations out of this test, including on native runners.
        scripts = self.base / 'installer scripts'
        shutil.copytree(HERE / 'macos', scripts)
        (scripts / 'console-owner').write_text('#!/bin/sh\nexit 1\n')
        (scripts / 'console-owner').chmod(0o755)
        (scripts / 'stop-service').write_text('#!/bin/sh\ntouch stopped\nexit 1\n')
        (scripts / 'stop-service').chmod(0o755)
        result = subprocess.run(['sh', scripts / 'preinstall', 'installer.pkg', '/', '/'],
                                cwd=self.base, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'console', result.stderr)
        self.assertFalse((self.base / 'stopped').exists())

    @unittest.skipIf(os.name == 'nt', 'POSIX modes')
    def test_mac_package_private_service_and_public_gui_and_sources(self):
        self.binaries()
        (self.stage / 'sources').mkdir()
        (self.stage / 'sources/source.tar.gz').write_bytes(b'source')
        root = self.base / 'payload'
        self.builder()['mac_payload'](self.stage, root, '1.2.3')
        app = root / 'Applications/TheLooper.app/Contents'
        info = plistlib.loads((app / 'Info.plist').read_bytes())
        self.assertEqual(info['LSMinimumSystemVersion'], '14.0')
        self.assertTrue(os.access(app / 'MacOS' / info['CFBundleExecutable'], os.X_OK))
        resources = app / 'Resources'
        self.assertEqual((resources / 'sources/source.tar.gz').read_bytes(), b'source')
        self.assertEqual((resources / 'licenses/Tor.txt').read_bytes(), b'fixture')
        daemon = root / 'Library/LaunchDaemons/org.thelooper.service.plist'
        job = plistlib.loads(daemon.read_bytes())
        self.assertEqual(job['Label'], 'org.thelooper.service')
        helper = '/Library/PrivilegedHelperTools/org.thelooper.service/thelooper-service'
        self.assertEqual(job['ProgramArguments'], [helper])
        exe = root / helper[1:]
        self.assertEqual(exe.parent.stat().st_mode & 0o777, 0o700)
        self.assertTrue(os.access(exe, os.X_OK))
        self.assertFalse((exe.parent / 'owner').exists())
        self.assertTrue(os.access(root / 'Library/Application Support/TheLooper/uninstall', os.X_OK))
        self.assertTrue((resources / 'Uninstall TheLooper.applescript').is_file())

    def test_refuses_to_package_private_state(self):
        self.binaries('.exe')
        for name in ('state', 'settings.json', 'control.cookie', 'torrc', 'tunnel.json'):
            with self.subTest(name=name):
                file = self.service / name
                file.write_text('test')
                with self.assertRaisesRegex(ValueError, 'private'):
                    self.builder()['validate'](self.stage, 'windows', 'x86_64')
                file.unlink()

    @unittest.skipIf(os.name == 'nt', 'POSIX shell')
    def test_console_owner_rejects_login_window_and_missing_identity(self):
        script = HERE / 'macos/console-owner'
        self.assertTrue(script.is_file(), 'console owner resolver missing')
        for uid, ok in [('501', True), ('0', False), ('', False), ('-1', False), ('501x', False)]:
            with self.subTest(uid=uid):
                # Replace the OS query, exercising the same resolver as the installer.
                result = subprocess.run(['sh', '-c', 'stat() { echo "$TEST_UID"; }; . "$0"',
                                         str(script)], env={'TEST_UID': uid}, capture_output=True)
                self.assertEqual(result.returncode == 0, ok)
                self.assertEqual(result.stdout.strip(), b'501' if ok else b'')


if __name__ == '__main__':
    unittest.main()
