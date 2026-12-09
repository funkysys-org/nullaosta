"""Importing the service must not touch the configured data directory."""
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ImportSafetyTests(unittest.TestCase):
    def test_import_has_no_data_dir_side_effect(self):
        env = dict(os.environ)
        env["DATA_DIR"] = "/proc/nullaosta-import-must-not-write"
        out = subprocess.check_output(
            [sys.executable, "-c", "import app.main; print('ok')"],
            cwd=ROOT, env=env, text=True)
        self.assertEqual(out.strip(), "ok")

    def test_release_version(self):
        from app import __version__
        self.assertEqual(__version__, "0.1.0")


if __name__ == "__main__":
    unittest.main()
