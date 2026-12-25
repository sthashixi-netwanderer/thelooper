import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class Packaging(unittest.TestCase):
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
