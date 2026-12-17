import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_site import compare


class SiteTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.files = ("index.html", "manifest.json", "LICENSE", "NOTICE", "rules/a.mrs")
        for name in self.files:
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(name.encode())

    def check(self, corrupt=None, redirect=False):
        def fetch(request, timeout):
            from io import BytesIO
            name = request.full_url.removeprefix("https://example.org/")
            response = BytesIO(name.encode() + (b"x" if name == corrupt else b""))
            response.status = 200
            response.geturl = lambda: request.full_url + ("/" if redirect else "")
            return response

        with patch("urllib.request.urlopen", fetch):
            compare("https://example.org/", self.root)

    def test_identical(self):
        self.check()

    def test_each_corrupt_file(self):
        for name in self.files:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "SHA-256"):
                self.check(name)

    def test_redirect(self):
        with self.assertRaisesRegex(ValueError, "Unexpected response"):
            self.check(redirect=True)

    def test_missing_metadata(self):
        (self.root / "NOTICE").unlink()
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.check()
