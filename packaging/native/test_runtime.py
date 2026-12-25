"""Offline tests: python -B -m unittest discover -s packaging/native -p test_runtime.py"""

import hashlib
import io
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        script = Path(__file__).with_name('runtime.py')
        self.assertTrue(script.is_file(), 'runtime packager missing')
        self.runtime = runpy.run_path(str(script))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_checksum_mismatch_never_reaches_extraction_or_stage(self):
        stage = self.root / 'stage'
        for target in ('windows-x86_64', 'macos-x86_64', 'macos-aarch64'):
            with self.subTest(target=target), patch('urllib.request.urlopen',
                                                   return_value=io.BytesIO(b'corrupt')):
                with self.assertRaisesRegex(ValueError, 'SHA-256'):
                    self.runtime['stage_runtime'](target, stage)
                self.assertFalse((stage / 'service').exists())
                self.assertFalse((stage / 'sources').exists())

    def test_valid_download_preserves_all_bytes(self):
        data = b'\x00\xff\x01' * 500_000
        dest = self.root / 'download'
        with patch('urllib.request.urlopen', return_value=io.BytesIO(data)):
            self.runtime['download']('https://example.org/bundle', hashlib.sha256(data).hexdigest(), dest)
        self.assertEqual(dest.read_bytes(), data)

    def test_stale_service_cannot_mix_with_verified_runtime(self):
        (self.root / 'service').mkdir()
        (self.root / 'service/old.dll').write_bytes(b'old')
        with patch('urllib.request.urlopen', side_effect=AssertionError('unexpected download')):
            with self.assertRaisesRegex(FileExistsError, 'service'):
                self.runtime['stage_runtime']('windows-x86_64', self.root)

    def test_sources_preserve_go_proxy_layout_and_license(self):
        cache = self.root / 'cache'
        module = cache / 'example.org/project/@v/v1.0.0.zip'
        module.parent.mkdir(parents=True)
        with zipfile.ZipFile(module, 'w') as archive:
            archive.writestr('example.org/project@v1.0.0/LICENSE', b'copyright notice')
            archive.writestr('example.org/project@v1.0.0/main.go', b'package main')
        module.with_suffix('.mod').write_bytes(b'module example.org/project')
        module.with_suffix('.lock').touch()
        self.runtime['include_modules'](cache, self.root, self.root)
        with zipfile.ZipFile(self.root / 'modules.zip') as sources:
            self.assertEqual(sources.read('example.org/project/@v/v1.0.0.zip'), module.read_bytes())
            self.assertEqual(sources.read('example.org/project/@v/v1.0.0.mod'), b'module example.org/project')
            self.assertNotIn('example.org/project/@v/v1.0.0.lock', sources.namelist())
        self.assertIn(b'copyright notice', (self.root / 'go-modules.txt').read_bytes())

    def test_mac_tor_requires_the_adjacent_dylib(self):
        bundle = self.root / 'tor.tar.gz'
        with tarfile.open(bundle, 'w:gz') as archive:
            for name in ('tor/tor', 'data/geoip', 'data/geoip6', 'docs/tor.txt',
                         'docs/libevent.txt', 'docs/openssl.txt', '../escape'):
                member = tarfile.TarInfo(name)
                member.size = 1
                archive.addfile(member, io.BytesIO(b'x'))
        with self.assertRaisesRegex(ValueError, 'libevent.*dylib'):
            self.runtime['unpack_tor'](bundle, self.root / 'service', False)
        self.assertFalse((self.root / 'escape').exists())

    def test_windows_requires_matching_embedded_wintun(self):
        wintun = self.root / 'wintun.zip'
        with zipfile.ZipFile(wintun, 'w') as archive:
            archive.writestr('wintun/bin/amd64/wintun.dll', b'official driver')
            archive.writestr('wintun/LICENSE.txt', b'terms')
        binary = self.root / 'sing-box.exe'
        binary.write_bytes(b'no driver')
        with self.assertRaisesRegex(ValueError, 'Wintun'):
            self.runtime['check_wintun'](binary, wintun, self.root / 'license.txt')
        binary.write_bytes(b'prefix official driver suffix')
        self.runtime['check_wintun'](binary, wintun, self.root / 'license.txt')
        self.assertEqual((self.root / 'license.txt').read_bytes(), b'terms')


if __name__ == '__main__':
    unittest.main()
