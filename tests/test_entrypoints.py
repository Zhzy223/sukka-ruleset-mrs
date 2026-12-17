import subprocess
import sys
import unittest
from pathlib import Path


class TestEntrypoints(unittest.TestCase):
    def test_direct_invocation(self):
        for script in Path(__file__).absolute().parent.glob("test_*.py"):
            with self.subTest(script=script.name):
                with subprocess.Popen(
                    [sys.executable, "-E", "-B", script, "--help"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                ) as result:
                    out, err = result.communicate(timeout=15)
                self.assertEqual(result.returncode, 0, err)
                self.assertIn("usage:", out.lower())
                self.assertFalse(list(script.parents[2].glob(f".test-run-{result.pid}-*")))


if __name__ == "__main__":
    unittest.main()
