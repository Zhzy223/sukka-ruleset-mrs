import sys
import tempfile
import unittest
from urllib.error import HTTPError, URLError
from pathlib import Path
from unittest.mock import patch

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[1]))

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

    def check(self, corrupt=None, redirect=False, failures=None):
        def fetch(request, timeout):
            from io import BytesIO
            name = request.full_url.removeprefix("https://example.org/")
            if name == "NOTICE" and failures:
                code = failures.pop()
                if code is None:
                    raise URLError("unexpected EOF")
                raise HTTPError(request.full_url, code, "unavailable", {}, None)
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

    @patch("time.sleep")
    def test_transient_failure(self, sleep):
        self.check(failures=[503])
        sleep.assert_called_once_with(1)

    @patch("time.sleep")
    def test_interrupted_connection(self, sleep):
        self.check(failures=[None])
        sleep.assert_called_once_with(1)

    @patch("time.sleep")
    def test_retry_limit(self, sleep):
        with self.assertRaises(HTTPError):
            self.check(failures=[503] * 3)
        self.assertEqual(sleep.call_count, 2)

    @patch("time.sleep")
    def test_missing_file(self, sleep):
        with self.assertRaises(HTTPError):
            self.check(failures=[404])
        sleep.assert_not_called()

    def test_missing_metadata(self):
        (self.root / "NOTICE").unlink()
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.check()

    def test_rejects_trailing_bytes_beyond_local_size(self):
        def fetch(request, timeout):
            from io import BytesIO
            name = request.full_url.removeprefix("https://example.org/")
            response = BytesIO((self.root / name).read_bytes() + b"x")
            response.status = 200
            response.geturl = lambda: request.full_url
            return response

        with patch("urllib.request.urlopen", fetch):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                compare("https://example.org/", self.root)


if __name__ == "__main__":
    unittest.main()
