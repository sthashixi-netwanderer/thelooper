import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class Packaging(unittest.TestCase):
    def test_package_removal_only_clears_its_own_service(self):
        script = Path(__file__).with_name('preremove').read_text()
        with tempfile.TemporaryDirectory() as folder:
            unit = Path(folder) / 'thelooperd.service'
            script = script.replace('/etc/systemd/system/thelooperd.service', str(unit))
            script = script.replace('/run/systemd/system', folder + '/no-systemd')
            for arg, prefix, keep in [('upgrade', '/usr', True), ('1', '/usr', True),
                                      ('failed-upgrade', '/usr', True),
                                      ('remove', '/usr/local', True), ('0', '/usr', False),
                                      ('remove', '/usr', False), ('0.1.0-1', '/usr', False),
                                      ('1.2.0-1', '/usr', False), ('12', '/usr', True)]:
                with self.subTest(arg=arg, prefix=prefix):
                    unit.write_text(f'ExecStart={prefix}/lib/thelooper/thelooperd run --owner-uid 1000\n')
                    subprocess.run(['sh', '-ec', script, 'preremove', arg], check=True)
                    self.assertEqual(unit.exists(), keep)

    def test_appimage_helper_survives_outside_fuse_during_setup(self):
        script = Path(__file__).with_name('AppRun')
        self.assertTrue(script.exists())
        with tempfile.TemporaryDirectory() as folder:
            app = Path(folder) / 'test app'
            lib = app / 'usr/lib/thelooper'
            lib.mkdir(parents=True)
            (lib / 'thelooper-gui').write_text('''#!/bin/sh
set -eu
helper=$(dirname "$0")/thelooperd
test -x "$helper"
test "$1" = --demo
test "$2" = 'two words'
printf '%s' "$helper"
''')
            (lib / 'thelooperd').write_text('helper')
            result = subprocess.check_output(['sh', str(script), '--demo', 'two words'],
                env=dict(os.environ, APPDIR=str(app), XDG_CACHE_HOME=folder), text=True)
            self.assertNotIn(str(app), result)
            self.assertFalse(Path(result).exists())
