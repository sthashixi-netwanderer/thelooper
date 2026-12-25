"""Smoke-test the build driver with disposable files and no system services."""
import runpy
import tempfile
import unittest
from pathlib import Path


class StageTest(unittest.TestCase):
    def test_windows_linker_resource_uses_original_logo(self):
        driver = runpy.run_path(str(Path(__file__).with_name('stage.py')))
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            rc = driver['icon_script'](work)
            self.assertIn('1 ICON "TheLooper.ico"', rc.read_text())
            self.assertTrue((work / 'TheLooper.ico').is_file())

    def test_incorrect_builder_fails_before_download(self):
        driver = runpy.run_path(str(Path(__file__).with_name('stage.py')))
        with self.assertRaises(ValueError):
            driver['check_host']('macos-aarch64', 'Darwin', 'x86_64')
        driver['check_host']('macos-aarch64', 'Darwin', 'arm64')
        driver['check_host']('windows-x86_64', 'Windows', 'AMD64')
