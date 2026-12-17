import sys
import contextlib
import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[1]))

import workflow_verify


class RoutingHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        state = self.server.state
        path = self.path.lstrip("/").split("?", 1)[0]
        state["requests"].append(path)
        state["headers"][path] = dict(self.headers)
        if path == "moved":
            self.send_response(302)
            self.send_header("Location", "/rules/a.txt")
            self.end_headers()
            return
        if path == "manifest.json" and state["manifest_failures"] > 0:
            state["manifest_failures"] -= 1
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path in state["statuses"]:
            self.send_response(state["statuses"][path])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        file_path = state["root"] / path
        if not file_path.is_file():
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class WorkflowVerifyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.site = self.root / "site"
        self.site.mkdir()
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
            server.thread.join(timeout=5)

    def write_site(self, files=None, manifest_overrides=None):
        if files is None:
            files = {
                "index.html": b"<html></html>",
                "LICENSE": b"license",
                "NOTICE": b"notice",
                "rules/a.txt": b"DOMAIN,example.com\n",
                "rules/b.txt": b"DOMAIN,example.org\n",
            }
        for name, data in files.items():
            target = self.site / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        shas = {
            name: hashlib.sha256(data).hexdigest()
            for name, data in files.items()
            if name != "manifest.json"
        }
        manifest = {
            "schema_version": 2,
            "sha256": shas,
            "counts": {"total": len(shas)},
        }
        if manifest_overrides is not None:
            manifest.update(manifest_overrides)
        manifest_bytes = json.dumps(manifest).encode("utf-8")
        (self.site / "manifest.json").write_bytes(manifest_bytes)
        return manifest, hashlib.sha256(manifest_bytes).hexdigest()

    def start_server(self, manifest_failures=0, statuses=None):
        server = ThreadingHTTPServer(("127.0.0.1", 0), RoutingHandler)
        server.state = {
            "root": self.site,
            "manifest_failures": manifest_failures,
            "statuses": statuses or {},
            "requests": [],
            "headers": {},
        }
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        server.thread = thread
        self.servers.append(server)
        host, port = server.server_address
        return f"http://{host}:{port}"

    def env(self, **values):
        saved = {key: os.environ.get(key) for key in values}
        for key, value in values.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

        def restore():
            for key, original in saved.items():
                if original is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = original

        self.addCleanup(restore)

    def test_inventory_changes_reports_added_and_removed_per_field(self):
        previous = {
            "files": {"sr/b.conf": {"bytes": 1}, "sr/a.conf": {"bytes": 1}},
            "skipped_deprecated": ["Clash/x.txt"],
        }
        current = {
            "files": {"sr/a.conf": {"bytes": 1}, "sr/c.conf": {"bytes": 1}},
            "skipped_deprecated": ["Clash/x.txt", "Clash/y.txt"],
        }
        lines = workflow_verify.inventory_changes(previous, current)
        self.assertEqual(
            lines,
            [
                'files added 1 ["sr/c.conf"]',
                'files removed 1 ["sr/b.conf"]',
                'skipped_deprecated added 1 ["Clash/y.txt"]',
                "skipped_deprecated removed 0 []",
            ],
        )

    def test_summarize_inventory_reads_files_and_prints_lines(self):
        previous_path = self.root / "previous.json"
        current_path = self.root / "current.json"
        previous_path.write_text(
            json.dumps({"files": ["a"], "skipped_deprecated": []}), encoding="utf-8"
        )
        current_path.write_text(
            json.dumps({"files": ["a", "b"], "skipped_deprecated": []}), encoding="utf-8"
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            workflow_verify.summarize_inventory(previous_path, current_path)
        self.assertEqual(
            output.getvalue().splitlines(),
            [
                'files added 1 ["b"]',
                "files removed 0 []",
                "skipped_deprecated added 0 []",
                "skipped_deprecated removed 0 []",
            ],
        )

    def test_file_metadata_hashes_named_files(self):
        (self.site / "LICENSE").write_bytes(b"license")
        (self.site / "NOTICE").write_bytes(b"notice")
        (self.site / "index.html").write_bytes(b"<html></html>")
        metadata = workflow_verify.file_metadata(self.site)
        self.assertEqual(
            metadata,
            {
                "LICENSE": hashlib.sha256(b"license").hexdigest(),
                "NOTICE": hashlib.sha256(b"notice").hexdigest(),
                "index.html": hashlib.sha256(b"<html></html>").hexdigest(),
            },
        )
        custom = workflow_verify.file_metadata(self.site, ("NOTICE",))
        self.assertEqual(
            custom, {"NOTICE": hashlib.sha256(b"notice").hexdigest()}
        )

    def test_fetch_file_sends_expected_headers_and_returns_bytes(self):
        self.write_site()
        base = self.start_server()
        self.assertEqual(
            workflow_verify.fetch_file(base, "rules/a.txt"), b"DOMAIN,example.com\n"
        )
        server = self.servers[0]
        self.assertEqual(server.state["requests"], ["rules/a.txt"])
        headers = server.state["headers"]["rules/a.txt"]
        self.assertEqual(headers["User-Agent"], workflow_verify.USER_AGENT)
        self.assertEqual(headers["Cache-Control"], "no-cache")

    def test_redirect_cannot_substitute_for_a_published_path(self):
        self.write_site()
        with self.assertRaisesRegex(RuntimeError, "redirect"):
            workflow_verify.fetch_file(self.start_server(), "moved")

    def test_fetch_file_rejects_non_200_and_missing_status(self):
        self.write_site()
        base = self.start_server(statuses={"empty": 204})
        with self.assertRaisesRegex(RuntimeError, "returned HTTP 204"):
            workflow_verify.fetch_file(f"{base}/", "empty")
        with self.assertRaises(HTTPError):
            workflow_verify.fetch_file(base, "missing.txt")

    def test_verify_file_accepts_match_and_rejects_mismatch(self):
        self.write_site()
        base = self.start_server()
        expected = hashlib.sha256(b"DOMAIN,example.com\n").hexdigest()
        workflow_verify.verify_file(base, "rules/a.txt", expected)
        with self.assertRaisesRegex(RuntimeError, "sha256 mismatch"):
            workflow_verify.verify_file(base, "rules/a.txt", "0" * 64)

    def test_verify_all_checks_every_file(self):
        self.write_site()
        base = self.start_server()
        expected = {
            name: hashlib.sha256(data).hexdigest()
            for name, data in {
                "rules/a.txt": b"DOMAIN,example.com\n",
                "rules/b.txt": b"DOMAIN,example.org\n",
            }.items()
        }
        workflow_verify.verify_all(base, expected)

    def test_verify_all_collects_sorted_errors_and_truncates(self):
        files = {f"f{index}.txt": b"data" for index in range(7)}
        manifest, _ = self.write_site(files)
        base = self.start_server()
        expected = {f"f{index}.txt": "0" * 64 for index in range(7)}
        with self.assertRaises(RuntimeError) as ctx:
            workflow_verify.verify_all(base, expected)
        message = str(ctx.exception)
        self.assertTrue(message.startswith("f0.txt:"))
        self.assertIn("f4.txt:", message)
        self.assertNotIn("f5.txt:", message)
        self.assertTrue(message.endswith(" ... and 2 more"))
        self.assertEqual(len(manifest["sha256"]), 7)

    def test_verify_all_single_error_has_no_suffix(self):
        self.write_site()
        base = self.start_server()
        expected = {"rules/a.txt": "0" * 64}
        with self.assertRaises(RuntimeError) as ctx:
            workflow_verify.verify_all(base, expected)
        message = str(ctx.exception)
        self.assertTrue(message.startswith("rules/a.txt:"))
        self.assertNotIn("more", message)

    def test_verify_all_five_errors_has_no_suffix(self):
        files = {f"f{index}.txt": b"data" for index in range(5)}
        self.write_site(files)
        base = self.start_server()
        expected = {f"f{index}.txt": "0" * 64 for index in range(5)}
        with self.assertRaises(RuntimeError) as ctx:
            workflow_verify.verify_all(base, expected)
        message = str(ctx.exception)
        self.assertNotIn("... and", message)
        self.assertIn("f4.txt:", message)

    def test_parse_manifest_validates_digest_schema_and_tables(self):
        files = {"rules/a.txt": b"data"}
        manifest, digest = self.write_site(files)
        data = (self.site / "manifest.json").read_bytes()
        self.assertEqual(
            workflow_verify.parse_manifest(data, digest), manifest["sha256"]
        )
        with self.assertRaisesRegex(RuntimeError, "manifest.json sha256 mismatch"):
            workflow_verify.parse_manifest(data, "0" * 64)

    def test_parse_manifest_rejects_bad_schema_version(self):
        for value in (None, 1):
            with self.subTest(value=value):
                manifest = {
                    "sha256": {"a": "b"},
                    "counts": {"total": 1},
                }
                if value is not None:
                    manifest["schema_version"] = value
                data = json.dumps(manifest).encode("utf-8")
                digest = hashlib.sha256(data).hexdigest()
                with self.assertRaisesRegex(RuntimeError, "schema_version is not 2"):
                    workflow_verify.parse_manifest(data, digest)

    def test_parse_manifest_rejects_bad_tables(self):
        cases = (
            {"schema_version": 2, "sha256": "x", "counts": {"total": 1}},
            {"schema_version": 2, "sha256": {}, "counts": {"total": 0}},
            {"schema_version": 2, "sha256": {"a": "b"}, "counts": ()},
            {"schema_version": 2, "sha256": {"a": "b"}, "counts": {"total": 2}},
        )
        for manifest in cases:
            with self.subTest(manifest=manifest):
                data = json.dumps(manifest).encode("utf-8")
                digest = hashlib.sha256(data).hexdigest()
                with self.assertRaisesRegex(RuntimeError, "sha256 table"):
                    workflow_verify.parse_manifest(data, digest)

    def test_manifest_rejects_type_coercion_and_invalid_hashes(self):
        with self.assertRaisesRegex(RuntimeError, "schema_version"):
            workflow_verify.parse_manifest(b"[]", hashlib.sha256(b"[]").hexdigest())
        for schema, count, digest in [
            (2.0, 1, "a" * 64), (2, True, "a" * 64), (2, 1.0, "a" * 64),
            (2, 1, 123), (2, 1, "z" * 64), (2, 1, "0" * 63), (2, 1, "0" * 65),
        ]:
            with self.subTest(schema=schema, count=count, digest=digest):
                data = json.dumps({"schema_version": schema, "counts": {"total": count},
                                   "sha256": {"a": digest}}).encode()
                with self.assertRaises(RuntimeError):
                    workflow_verify.parse_manifest(data, hashlib.sha256(data).hexdigest())

    def test_parse_manifest_rejects_invalid_json(self):
        data = b"{bad"
        digest = hashlib.sha256(data).hexdigest()
        with self.assertRaises(json.JSONDecodeError):
            workflow_verify.parse_manifest(data, digest)

    def test_verify_attempt_checks_manifest_files_and_metadata(self):
        manifest, digest = self.write_site()
        base = self.start_server()
        metadata = workflow_verify.file_metadata(self.site)
        self.assertEqual(
            workflow_verify.verify_attempt(base, digest, metadata),
            manifest["counts"]["total"],
        )
        with self.assertRaisesRegex(RuntimeError, "sha256 mismatch"):
            workflow_verify.verify_attempt(base, digest, {"rules/a.txt": "0" * 64})

    def test_verify_live_passes_on_first_attempt(self):
        manifest, digest = self.write_site()
        base = self.start_server()
        metadata = workflow_verify.file_metadata(self.site)
        sleeps = []
        stdout = io.StringIO()
        stderr = io.StringIO()
        attempt = workflow_verify.verify_live(
            base + "/",
            digest,
            metadata,
            sleep=sleeps.append,
            stdout=stdout,
            stderr=stderr,
        )
        self.assertEqual(attempt, 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(
            stdout.getvalue().strip(),
            f"Live smoke check passed on attempt 1: manifest.json and {manifest['counts']['total']} files match",
        )
        self.assertEqual(stderr.getvalue(), "")

    def test_verify_live_retries_transient_failures(self):
        manifest, digest = self.write_site()
        base = self.start_server(manifest_failures=2)
        metadata = workflow_verify.file_metadata(self.site)
        sleeps = []
        stdout = io.StringIO()
        stderr = io.StringIO()
        attempt = workflow_verify.verify_live(
            base,
            digest,
            metadata,
            attempts=4,
            delay=7,
            sleep=sleeps.append,
            stdout=stdout,
            stderr=stderr,
        )
        self.assertEqual(attempt, 3)
        self.assertEqual(sleeps, [7, 7])
        lines = stderr.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("attempt 1/4 failed", lines[0])
        self.assertIn("attempt 2/4 failed", lines[1])
        self.assertIn("passed on attempt 3", stdout.getvalue())

    def test_verify_live_raises_after_last_attempt(self):
        manifest, digest = self.write_site()
        base = self.start_server(manifest_failures=10)
        metadata = workflow_verify.file_metadata(self.site)
        sleeps = []
        stderr = io.StringIO()
        with self.assertRaises(HTTPError):
            workflow_verify.verify_live(
                base,
                digest,
                metadata,
                attempts=2,
                delay=3,
                sleep=sleeps.append,
                stdout=io.StringIO(),
                stderr=stderr,
            )
        self.assertEqual(sleeps, [3])
        self.assertEqual(len(stderr.getvalue().splitlines()), 2)
        self.assertIn("attempt 2/2 failed", stderr.getvalue())

    def test_verify_live_with_zero_attempts_raises(self):
        manifest, digest = self.write_site()
        metadata = workflow_verify.file_metadata(self.site)
        base = self.start_server()
        with self.assertRaisesRegex(RuntimeError, "did not run"):
            workflow_verify.verify_live(
                base, digest, metadata, attempts=0, sleep=lambda _: None
            )

    def test_verify_live_uses_default_streams_and_environment_cli(self):
        manifest, digest = self.write_site()
        base = self.start_server()
        metadata = workflow_verify.file_metadata(self.site)
        self.env(
            PAGE_URL=base,
            EXPECTED_MANIFEST_SHA=digest,
            METADATA=json.dumps(metadata),
        )
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            workflow_verify.run_live_from_env()
        self.assertIn("Live smoke check passed on attempt 1", stdout.getvalue())
        self.assertEqual(workflow_verify.main(["verify-live"]), 0)

    def test_main_summarize_metadata_and_usage(self):
        (self.site / "LICENSE").write_bytes(b"license")
        (self.site / "NOTICE").write_bytes(b"notice")
        (self.site / "index.html").write_bytes(b"<html></html>")
        previous_path = self.root / "previous.json"
        current_path = self.root / "current.json"
        previous_path.write_text(
            json.dumps({"files": [], "skipped_deprecated": []}), encoding="utf-8"
        )
        current_path.write_text(
            json.dumps({"files": ["a"], "skipped_deprecated": []}), encoding="utf-8"
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(
                workflow_verify.main(["summarize", str(previous_path), str(current_path)]),
                0,
            )
        self.assertIn('files added 1 ["a"]', output.getvalue())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(workflow_verify.main(["metadata", str(self.site)]), 0)
        self.assertEqual(
            json.loads(output.getvalue()),
            {name: hashlib.sha256(data).hexdigest() for name, data in {
                "LICENSE": b"license",
                "NOTICE": b"notice",
                "index.html": b"<html></html>",
            }.items()},
        )
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                workflow_verify.main([])
            with self.assertRaises(SystemExit):
                workflow_verify.main(["unknown"])

    def test_deploy_job_checks_out_repository_before_verify_live(self):
        workflow_path = (
            Path(__file__).absolute().parent.parent
            / ".github"
            / "workflows"
            / "sync-rules.yml"
        )
        text = workflow_path.read_text(encoding="utf-8")
        deploy_section = text.split("\n  deploy:\n", 1)[1]
        self.assertIn("contents: read", deploy_section)
        checkout_pos = deploy_section.find("actions/checkout@")
        verify_pos = deploy_section.find("python3 workflow_verify.py verify-live")
        self.assertNotEqual(checkout_pos, -1)
        self.assertNotEqual(verify_pos, -1)
        self.assertLess(checkout_pos, verify_pos)


if __name__ == "__main__":
    unittest.main()
