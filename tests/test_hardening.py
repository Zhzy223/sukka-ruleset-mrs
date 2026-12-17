import sys
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[1]))

import build_rules

if __package__:
    from .test_build_rules import (
        DEPRECATED_BYTES,
        MIHOMO,
        TEST_COMMIT,
        create_compact_fixture,
        rule_file_bytes,
    )
else:
    from test_build_rules import (
        DEPRECATED_BYTES,
        MIHOMO,
        TEST_COMMIT,
        create_compact_fixture,
        rule_file_bytes,
    )


class HardeningCase(unittest.TestCase):
    def setUp(self):
        self.case_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.case_dir, ignore_errors=True)

    def build_compact(self, name: str = "fixture", out_name: str = "dist"):
        fixture = create_compact_fixture(self.case_dir / name)
        out = self.case_dir / out_name
        build_rules.build_rules(
            source_dir=fixture,
            mihomo=MIHOMO,
            out_dir=out,
            upstream_commit=TEST_COMMIT,
        )
        return fixture, out

    def init_repo(self, name: str = "repo") -> tuple[Path, str]:
        repo = self.case_dir / name
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.name", "Test User"], check=True
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
            check=True,
        )
        (repo / "README.md").write_text("readme\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "commit", "-q", "--no-gpg-sign", "-m", "init"],
            check=True,
        )
        commit = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
        ).strip()
        return repo, commit


class SpecAndValidationTests(HardeningCase):
    def test_spec_path_errors_and_variants(self):
        cases = (
            ("Clash/non_ip/lan.txt/extra", "unexpected upstream path"),
            ("Other/non_ip/lan.txt", "unsupported upstream side"),
            ("Clash/other/lan.txt", "unsupported upstream layer"),
            ("Clash/non_ip/lan.conf", "expected a .txt file"),
            ("List/non_ip/lan.txt", "expected a .conf file"),
            ("Clash/non_ip/.txt", "empty rule set name"),
        )
        for upstream_path, pattern in cases:
            with self.subTest(upstream_path=upstream_path):
                with self.assertRaisesRegex(build_rules.ValidationError, pattern):
                    build_rules.spec_for_upstream_path(upstream_path)

        expect = {
            "Clash/domainset/apple_cdn.txt": (
                "mihomo/domainset/apple_cdn.mrs",
                "domain",
                "mrs",
                "clash-domain",
            ),
            "Clash/ip/china_ip.txt": (
                "mihomo/ip/china_ip.mrs",
                "ipcidr",
                "mrs",
                "clash-ipv4-cidr",
            ),
            "Clash/ip/china_ip_ipv6.txt": (
                "mihomo/ip/china_ip_ipv6.mrs",
                "ipcidr",
                "mrs",
                "clash-ipv6-cidr",
            ),
            "Clash/ip/domestic.txt": (
                "mihomo/ip/domestic.txt",
                "classical",
                "text",
                "clash-rules",
            ),
            "Clash/non_ip/china_ip.txt": (
                "mihomo/non_ip/china_ip.txt",
                "classical",
                "text",
                "clash-rules",
            ),
            "List/domainset/apple_cdn.conf": (
                "sr/domainset/apple_cdn.conf",
                "domain-set",
                "conf",
                "list-domainset",
            ),
            "List/non_ip/lan.conf": (
                "sr/non_ip/lan.conf",
                "rule-set",
                "conf",
                "sr-rules",
            ),
            "List/ip/domestic.conf": (
                "sr/ip/domestic.conf",
                "rule-set",
                "conf",
                "sr-rules",
            ),
        }
        for upstream_path, expected in expect.items():
            with self.subTest(upstream_path=upstream_path):
                spec = build_rules.spec_for_upstream_path(upstream_path)
                self.assertEqual(
                    (
                        spec.output_path,
                        spec.behavior,
                        spec.format,
                        spec.validation_kind,
                    ),
                    expected,
                )

    def test_validate_domain_empty_and_parse_empty_file(self):
        with self.assertRaisesRegex(build_rules.ValidationError, "empty domain"):
            build_rules.validate_domain("", label="test")
        with self.assertRaisesRegex(build_rules.ValidationError, "empty file"):
            build_rules.parse_and_validate_file(
                b"", upstream_path="Clash/non_ip/lan.txt"
            )

    def test_domain_boundaries_and_cidr_strictness(self):
        build_rules.validate_domain("example.com", label="test")
        with self.assertRaisesRegex(build_rules.ValidationError, "invalid domain"):
            build_rules.validate_domain("*.example.com", label="test")
        longest = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
        self.assertEqual(len(longest), 253)
        build_rules.validate_domain(longest, label="test")
        build_rules.validate_domain("a" * 63 + ".com", label="test")
        with self.assertRaisesRegex(build_rules.ValidationError, "253"):
            build_rules.validate_domain(longest + "e", label="test")
        with self.assertRaisesRegex(build_rules.ValidationError, "invalid domain"):
            build_rules.validate_domain("a" * 64 + ".com", label="test")
        with self.assertRaisesRegex(build_rules.ValidationError, "invalid domain"):
            build_rules.validate_domain("a..b", label="test")
        with self.assertRaisesRegex(build_rules.ValidationError, "invalid CIDR"):
            build_rules.validate_cidr("192.0.2.1/24", version=4, label="test")
        build_rules.validate_cidr("192.0.2.0/24", version=4, label="test")

    def test_port_and_source_ip_boundaries(self):
        clash = build_rules.spec_for_upstream_path("Clash/non_ip/lan.txt")
        sr = build_rules.spec_for_upstream_path("List/non_ip/lan.conf")
        build_rules.validate_rows(
            clash, ["DST-PORT,1", "DST-PORT,443", "SRC-PORT,1-65535"]
        )
        build_rules.validate_rows(
            sr, ["DEST-PORT,1", "DEST-PORT,65535", "SRC-IP,10.0.0.1/8"]
        )
        for row in ("DST-PORT,0", "DST-PORT,65536", "DST-PORT,10-5"):
            with self.subTest(row=row):
                with self.assertRaisesRegex(build_rules.ValidationError, "invalid port range"):
                    build_rules.validate_rows(clash, [row])
        with self.assertRaisesRegex(build_rules.ValidationError, "invalid source"):
            build_rules.validate_rows(sr, ["SRC-IP,not-an-ip"])
        with self.assertRaisesRegex(
            build_rules.ValidationError, "malformed IP-ASN value 'AS'"
        ):
            build_rules.validate_rows(clash, ["IP-ASN,AS"])

    def test_deprecated_title_with_rows_is_active(self):
        raw = rule_file_bytes("Deprecated", ["DOMAIN,example.com"])
        parsed = build_rules.parse_and_validate_file(
            raw, upstream_path="Clash/non_ip/lan.txt"
        )
        self.assertFalse(parsed.deprecated)
        self.assertEqual(parsed.rows, ("DOMAIN,example.com",))
        self.assertEqual(parsed.license, "AGPL-3.0")

    def test_find_header_end_rejects_missing_rule_rows(self):
        with self.assertRaisesRegex(build_rules.ValidationError, "no rule rows"):
            build_rules._find_header_end(["#####", "#####"], "path")

    def test_parse_empty_rule_set_reports_no_rows(self):
        raw = rule_file_bytes("Fixture empty", [])
        with self.assertRaisesRegex(build_rules.ValidationError, "no rule rows"):
            build_rules.parse_and_validate_file(
                raw, upstream_path="Clash/non_ip/lan.txt"
            )

    def test_discover_and_load_missing_source(self):
        missing = self.case_dir / "missing"
        with self.assertRaisesRegex(
            build_rules.ValidationError, "source directory not found"
        ):
            build_rules.discover_upstream_files(missing)
        with self.assertRaisesRegex(
            build_rules.ValidationError, "source directory not found"
        ):
            build_rules._load_and_validate_source(missing, upstream_commit=None)

    def test_source_commit_validation_non_git(self):
        fixture = create_compact_fixture(self.case_dir / "fixture")
        is_git, *_ = build_rules._load_and_validate_source(
            fixture, upstream_commit=None
        )
        self.assertFalse(is_git)
        with self.assertRaisesRegex(
            build_rules.ValidationError, "invalid upstream_commit"
        ):
            build_rules._load_and_validate_source(fixture, upstream_commit="bad")

    def test_no_active_rule_files_is_rejected(self):
        fixture = self.case_dir / "deprecated-only"
        target = fixture / "Clash/domainset/reject_sukka.txt"
        target.parent.mkdir(parents=True)
        target.write_bytes(DEPRECATED_BYTES)
        with self.assertRaisesRegex(
            build_rules.ValidationError, "no active rule files"
        ):
            build_rules._load_and_validate_source(fixture, upstream_commit=None)

    def test_non_git_source_enforces_minimum_counts(self):
        fixture = self.case_dir / "tiny"
        target = fixture / "Clash/domainset/apple_cdn.txt"
        target.parent.mkdir(parents=True)
        target.write_bytes(rule_file_bytes("Tiny", ["+.example.com"]))
        with self.assertRaisesRegex(build_rules.ValidationError, "below minimum"):
            build_rules._load_and_validate_source(fixture, upstream_commit=None)

    def test_minimum_counts_check_each_format(self):
        def make(format_name):
            return build_rules.RuleFileSpec(
                upstream_path="x",
                side="Clash",
                layer="domainset",
                stem="x",
                output_path="x",
                behavior="domain",
                format=format_name,
                validation_kind="clash-domain",
            )

        cases = (
            ([make("mrs")] + [make("text")] * 56 + [make("conf")] * 67,
             "mihomo .mrs count 1 is below minimum 12"),
            ([make("mrs")] * 12 + [make("conf")] * 67,
             "mihomo .txt count 0 is below minimum 56"),
            ([make("mrs")] * 12 + [make("text")] * 56,
             "sr .conf count 0 is below minimum 67"),
        )
        for specs, pattern in cases:
            with self.subTest(pattern=pattern):
                with self.assertRaisesRegex(build_rules.ValidationError, pattern):
                    build_rules.validate_minimum_counts(specs)


class GitHelperTests(HardeningCase):
    def test_run_git_timeout_and_missing_executable(self):
        with self.assertRaisesRegex(build_rules.ValidationError, "timed out"):
            build_rules._run_git(
                self.case_dir,
                ["-c", "alias.slow=!exec sleep 2", "slow"],
                timeout=0.05,
            )
        saved = os.environ.get("PATH")
        os.environ["PATH"] = ""
        try:
            with self.assertRaisesRegex(
                build_rules.ValidationError, "failed to execute git"
            ):
                build_rules._run_git(self.case_dir, ["status"])
        finally:
            if saved is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = saved

    def test_resolve_head_commit_and_build_without_explicit_commit(self):
        repo, commit = self.init_repo()
        self.assertEqual(build_rules._resolve_git_commit(repo, None), commit)
        with self.assertRaisesRegex(
            build_rules.ValidationError, "no active rule files"
        ):
            build_rules.build_rules(
                source_dir=repo,
                out_dir=self.case_dir / "out",
                mihomo=MIHOMO,
                upstream_commit=None,
            )

    def test_resolve_commit_rejects_sha256_repo_and_non_commit(self):
        sha256_repo = self.case_dir / "sha256"
        subprocess.run(
            ["git", "init", "-q", "--object-format=sha256", str(sha256_repo)],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(sha256_repo), "config", "user.name", "Test User"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(sha256_repo), "config", "user.email", "test@example.com"],
            check=True,
        )
        (sha256_repo / "file.txt").write_text("x\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(sha256_repo), "add", "-A"], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(sha256_repo),
                "commit",
                "-q",
                "--no-gpg-sign",
                "-m",
                "init",
            ],
            check=True,
        )
        with self.assertRaisesRegex(
            build_rules.ValidationError, "resolved invalid commit"
        ):
            build_rules._resolve_git_commit(sha256_repo, None)

        repo, _ = self.init_repo("tagged")
        subprocess.run(
            ["git", "-C", str(repo), "tag", "-a", "v1", "-m", "tag"], check=True
        )
        tag_sha = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "v1"], text=True
        ).strip()
        with self.assertRaisesRegex(
            build_rules.ValidationError, "resolved to"
        ):
            build_rules._resolve_git_commit(repo, tag_sha)

    def test_git_blob_sha_supports_sha256_and_rejects_other_lengths(self):
        data = b"payload"
        header = f"blob {len(data)}\0".encode("ascii")
        self.assertEqual(
            build_rules._git_blob_sha(data, hex_len=64),
            hashlib.sha256(header + data).hexdigest(),
        )
        self.assertEqual(
            build_rules._git_blob_sha(data, hex_len=40),
            hashlib.sha1(header + data).hexdigest(),
        )
        with self.assertRaisesRegex(
            build_rules.ValidationError, "unsupported git object hash length"
        ):
            build_rules._git_blob_sha(data, hex_len=32)

    def test_verify_tree_contents_and_git_source_paths(self):
        repo, commit = self.init_repo("tree")
        rule_path = repo / "Clash/non_ip/lan.txt"
        rule_path.parent.mkdir(parents=True)
        raw = rule_file_bytes("Fixture", ["DOMAIN,example.com"])
        rule_path.write_bytes(raw)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "commit", "-q", "--no-gpg-sign", "-m", "rule"],
            check=True,
        )
        commit = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
        ).strip()
        expected = build_rules._git_blob_sha(raw, hex_len=40)
        entries = {"Clash/non_ip/lan.txt": expected}
        self.assertEqual(
            build_rules._verify_tree_contents(repo, entries, commit),
            {"Clash/non_ip/lan.txt": raw},
        )
        with self.assertRaisesRegex(
            build_rules.ValidationError, "content differs"
        ):
            build_rules._verify_tree_contents(
                repo, {"Clash/non_ip/lan.txt": "0" * 40}, commit
            )
        is_git, files, raw_files, parsed, skipped, active = (
            build_rules._load_and_validate_source(repo, upstream_commit=commit)
        )
        self.assertTrue(is_git)
        self.assertEqual(files, [("Clash/non_ip/lan.txt", rule_path)])
        self.assertEqual(raw_files["Clash/non_ip/lan.txt"], raw)
        self.assertEqual(skipped, [])
        self.assertEqual(len(active), 1)
        self.assertEqual(parsed["Clash/non_ip/lan.txt"].rule_count, 1)

    def test_collect_side_files_rejects_bad_entries(self):
        root = self.case_dir / "root"
        root.mkdir()
        self.assertEqual(build_rules._collect_side_files(root), set())
        (root / "Clash").write_text("file", encoding="utf-8")
        with self.assertRaisesRegex(
            build_rules.ValidationError, "expected directory in git upstream"
        ):
            build_rules._collect_side_files(root)
        (root / "Clash").unlink()
        target = self.case_dir / "target"
        target.mkdir()
        (root / "List").symlink_to(target)
        with self.assertRaisesRegex(
            build_rules.ValidationError, "List: symlink is not allowed"
        ):
            build_rules._collect_side_files(root)
        (root / "List").unlink()
        nested = root / "Clash/non_ip"
        nested.mkdir(parents=True)
        (nested / "a.txt").write_text("rule", encoding="utf-8")
        (nested / "link").symlink_to(target)
        with self.assertRaisesRegex(
            build_rules.ValidationError, "symlink is not allowed"
        ):
            build_rules._collect_side_files(root)
        (nested / "link").unlink()
        pipe = nested / "pipe"
        os.mkfifo(pipe)
        with self.assertRaisesRegex(
            build_rules.ValidationError, "non-regular file is not allowed"
        ):
            build_rules._collect_side_files(root)
        pipe.unlink()
        list_dir = root / "List/domainset"
        list_dir.mkdir(parents=True)
        (list_dir / "b.conf").write_text("rule", encoding="utf-8")
        self.assertEqual(
            build_rules._collect_side_files(root),
            {"Clash/non_ip/a.txt", "List/domainset/b.conf"},
        )

    def test_parse_tree_entries_accepts_regular_blobs_and_rejects_others(self):
        raw = (
            b"100644 blob abc123\tClash/non_ip/a.txt\x00"
            b"100755 blob def456\tList/non_ip/b.conf\x00\x00"
        )
        self.assertEqual(
            build_rules._parse_tree_entries(raw, TEST_COMMIT),
            {
                "Clash/non_ip/a.txt": "abc123",
                "List/non_ip/b.conf": "def456",
            },
        )
        bad_entries = (
            b"120000 blob abc123\tClash/link\x00",
            b"040000 tree abc123\tClash/dir\x00",
            b"100644 commit abc123\tClash/file\x00",
        )
        for entry in bad_entries:
            with self.subTest(entry=entry):
                with self.assertRaisesRegex(
                    build_rules.ValidationError, "unsupported git tree entry"
                ):
                    build_rules._parse_tree_entries(entry, TEST_COMMIT)


class SourceVerificationTests(HardeningCase):
    def test_coverage_domain_forms_and_host_bits(self):
        self.assertEqual(
            build_rules._coverage("domain", {"+.example"}), {"+.example"}
        )
        self.assertEqual(
            build_rules._coverage("domain", {"example", "+.example"}),
            {"+.example"},
        )
        self.assertEqual(build_rules._coverage("domain", {"example"}), {"example"})
        self.assertEqual(
            build_rules._coverage("domain", {"a.example", "+.example"}),
            {"+.example"},
        )
        self.assertEqual(
            build_rules._coverage("ipcidr", {"192.0.2.1/24"}),
            {"192.0.2.0/24"},
        )
        self.assertEqual(
            build_rules._coverage("ipcidr", {"1.1.8.0/24", "1.1.9.0/24"}),
            {"1.1.8.0/23"},
        )

    def test_render_table_escapes_quotes(self):
        meta = {
            "sha256": 'a"b',
            "behavior": 'b"',
            "format": "text",
            "rule_count": 1,
            "bytes": 1,
            "license": 'l"',
        }
        row = build_rules._render_table(['x"y'], {'x"y': meta})
        self.assertIn('href="x&quot;y"', row)
        self.assertIn('title="a&quot;b"', row)
        self.assertIn("<code>b&quot;</code>", row)
        self.assertIn(">l&quot;<", row)

    def test_render_index_classifies_mihomo_text_separately(self):
        files = {
            "mihomo/a.mrs": {
                "behavior": "domain",
                "format": "mrs",
                "rule_count": 1,
                "bytes": 1,
                "license": "AGPL-3.0",
                "sha256": "a" * 64,
            },
            "mihomo/b.txt": {
                "behavior": "classical",
                "format": "text",
                "rule_count": 1,
                "bytes": 1,
                "license": "AGPL-3.0",
                "sha256": "b" * 64,
            },
            "sr/c.conf": {
                "behavior": "rule-set",
                "format": "conf",
                "rule_count": 1,
                "bytes": 1,
                "license": "AGPL-3.0",
                "sha256": "c" * 64,
            },
        }
        manifest = {
            "files": files,
            "counts": {"mihomo_mrs": 1, "mihomo_txt": 1, "sr_conf": 1, "total": 3},
            "upstream_commit": None,
            "mihomo_version": "v1",
            "skipped_deprecated": [],
        }
        text = build_rules._render_index(manifest)
        self.assertEqual(text.count('href="mihomo/a.mrs"'), 1)
        self.assertEqual(text.count('href="mihomo/b.txt"'), 1)
        self.assertEqual(text.count('href="sr/c.conf"'), 1)

    def test_render_index_keeps_metadata_columns_single_line(self):
        manifest = {
            "files": {},
            "counts": {"mihomo_mrs": 0, "mihomo_txt": 0, "sr_conf": 0, "total": 0},
            "upstream_commit": None,
            "mihomo_version": "v1",
            "skipped_deprecated": [],
        }
        text = build_rules._render_index(manifest)
        style = text.split("<style>", 1)[1].split("</style>", 1)[0]
        rule = re.search(r"th,\s*td:not\(:first-child\)\s*\{([^}]*)\}", style)
        self.assertIsNotNone(rule)
        declarations = rule.group(1)
        self.assertRegex(declarations, r"white-space:\s*nowrap")
        self.assertRegex(declarations, r"overflow-wrap:\s*normal")

    def test_verify_source_metadata_rejects_each_field(self):
        spec = build_rules.spec_for_upstream_path("Clash/non_ip/lan.txt")
        parsed = build_rules.ParsedRuleFile(
            spec=spec,
            deprecated=False,
            rows=("DOMAIN,example.com",),
            license="AGPL-3.0",
        )
        base = {
            "upstream_path": "Clash/non_ip/lan.txt",
            "behavior": "classical",
            "format": "text",
            "license": "AGPL-3.0",
            "rule_count": 1,
        }
        build_rules._verify_source_metadata("mihomo/non_ip/lan.txt", base, parsed)
        changes = {
            "upstream_path": "Clash/non_ip/other.txt",
            "behavior": "domain",
            "format": "mrs",
            "license": "CC BY-SA 2.0",
            "rule_count": 2,
        }
        for key, value in changes.items():
            meta = dict(base)
            meta[key] = value
            with self.subTest(key=key):
                with self.assertRaisesRegex(
                    build_rules.ValidationError, "metadata does not match upstream"
                ):
                    build_rules._verify_source_metadata(
                        "mihomo/non_ip/lan.txt", meta, parsed
                    )

    def test_verify_against_source_rejects_extra_paths(self):
        spec = build_rules.spec_for_upstream_path("Clash/non_ip/lan.txt")
        parsed = build_rules.ParsedRuleFile(
            spec=spec,
            deprecated=False,
            rows=("DOMAIN,example.com",),
            license="AGPL-3.0",
        )
        out = self.case_dir / "out"
        (out / "mihomo/non_ip").mkdir(parents=True)
        (out / spec.output_path).write_bytes(b"x")
        meta = {
            "upstream_path": "Clash/non_ip/lan.txt",
            "behavior": "classical",
            "format": "text",
            "license": "AGPL-3.0",
            "rule_count": 1,
        }
        files = {spec.output_path: meta, "mihomo/non_ip/extra.txt": meta}
        with self.assertRaisesRegex(
            build_rules.ValidationError, "unexpected file"
        ):
            build_rules._verify_against_source(
                out,
                {"skipped_deprecated": []},
                files,
                {spec.upstream_path: parsed},
                {spec.upstream_path: b"x"},
                [],
                mihomo=None,
            )


class ManifestHelperTests(HardeningCase):
    def test_write_manifest_preserves_unicode_and_sorted_keys(self):
        stage = self.case_dir / "stage"
        stage.mkdir()
        manifest = {
            "schema_version": 2,
            "upstream_repo": build_rules.UPSTREAM_REPO,
            "upstream_commit": None,
            "builder_sha256": "0" * 64,
            "mihomo_version": "mihomo-é",
            "counts": {"mihomo_mrs": 0, "mihomo_txt": 0, "sr_conf": 0, "total": 0},
            "skipped_deprecated": [],
            "sha256": {},
            "files": {},
        }
        build_rules._write_manifest(stage, manifest)
        text = (stage / "manifest.json").read_text(encoding="utf-8")
        self.assertEqual(json.loads(text), manifest)
        self.assertIn('"mihomo_version": "mihomo-é"', text)
        self.assertNotIn("\\u00e9", text)
        self.assertLess(
            text.index('"builder_sha256"'), text.index('"schema_version"')
        )
        self.assertEqual((stage / ".nojekyll").read_bytes(), b"")
        self.assertIn("mihomo-é", (stage / "index.html").read_text(encoding="utf-8"))

    def test_manifest_provenance_and_table_errors(self):
        _, base = self.build_compact()
        with self.assertRaisesRegex(
            build_rules.ValidationError, "output directory not found"
        ):
            build_rules.verify_dir(self.case_dir / "missing")
        with self.assertRaisesRegex(
            build_rules.ValidationError, "invalid manifest.json"
        ):
            bad = self.case_dir / "bad-json"
            shutil.copytree(base, bad)
            (bad / "manifest.json").write_text("{bad", encoding="utf-8")
            build_rules.verify_dir(bad)

        cases = (
            ("schema", lambda m: m.update(schema_version=1), "schema_version"),
            ("version", lambda m: m.update(mihomo_version=""), "mihomo_version"),
            (
                "skipped-str",
                lambda m: m.update(skipped_deprecated="bad"),
                "skipped_deprecated",
            ),
            (
                "skipped-item",
                lambda m: m.update(skipped_deprecated=[1]),
                "skipped_deprecated",
            ),
            (
                "sha-none",
                lambda m: m.update(sha256=None),
                "missing sha256 or files table",
            ),
            (
                "files-none",
                lambda m: m.update(files=None),
                "missing sha256 or files table",
            ),
            (
                "empty-files",
                lambda m: m.update(files={}, sha256={}, skipped_deprecated=[]),
                "no files listed",
            ),
        )
        for name, mutate, pattern in cases:
            with self.subTest(name=name):
                dist = self.case_dir / name
                shutil.copytree(base, dist)
                manifest = json.loads((dist / "manifest.json").read_text())
                mutate(manifest)
                (dist / "manifest.json").write_text(json.dumps(manifest))
                with self.assertRaisesRegex(build_rules.ValidationError, pattern):
                    build_rules.verify_dir(dist)

        with self.assertRaisesRegex(
            build_rules.ValidationError, "invalid upstream_commit"
        ):
            build_rules.verify_dir(base, upstream_commit="bad")
        with self.assertRaisesRegex(
            build_rules.ValidationError, "upstream_commit mismatch"
        ):
            build_rules.verify_dir(base, upstream_commit="0" * 40)

    def test_file_metadata_validation_branches(self):
        spec = build_rules.spec_for_upstream_path("Clash/non_ip/lan.txt")
        path = spec.output_path
        sha = "a" * 64
        meta = {
            "bytes": 1,
            "rule_count": 1,
            "license": "AGPL-3.0",
            "upstream_path": "Clash/non_ip/lan.txt",
            "behavior": "classical",
            "format": "text",
            "sha256": sha,
        }
        self.assertEqual(
            build_rules._verify_file_metadata(path, meta, sha).output_path, path
        )
        cases = (
            (
                "output-path",
                dict(meta, upstream_path="Clash/non_ip/other.txt"),
                "inconsistent metadata",
            ),
            ("behavior", dict(meta, behavior="domain"), "inconsistent metadata"),
            ("format", dict(meta, format="mrs"), "inconsistent metadata"),
            ("rule-count-zero", dict(meta, rule_count=0), "inconsistent metadata"),
            ("rule-count-bool", dict(meta, rule_count=True), "inconsistent metadata"),
            ("rule-count-text", dict(meta, rule_count="1"), "inconsistent metadata"),
            ("license", dict(meta, license="MIT"), "invalid license"),
            (
                "malformed",
                dict(meta, extra=True),
                "malformed metadata",
            ),
            ("not-dict", set(build_rules._EXPECTED_META_KEYS), "malformed metadata"),
            ("conflict", meta, "conflicting sha256"),
        )
        for name, value, pattern in cases:
            expected_sha = "b" * 64 if name == "conflict" else sha
            with self.subTest(name=name):
                with self.assertRaisesRegex(build_rules.ValidationError, pattern):
                    build_rules._verify_file_metadata(path, value, expected_sha)
        for bad_path in ("/abs/mihomo/x", "mihomo/non_ip/../x", "other/x"):
            with self.subTest(bad_path=bad_path):
                with self.assertRaisesRegex(
                    build_rules.ValidationError, "invalid published path"
                ):
                    build_rules._verify_file_metadata(bad_path, meta, sha)

    def test_verify_file_contents_magic_and_digest(self):
        out = self.case_dir / "out"
        out.mkdir()
        mrs_spec = build_rules.spec_for_upstream_path("Clash/domainset/apple_cdn.txt")
        target = out / mrs_spec.output_path
        target.parent.mkdir(parents=True)
        target.write_bytes(b"hello")
        meta = {"bytes": 5, "sha256": hashlib.sha256(b"hello").hexdigest()}
        with self.assertRaisesRegex(
            build_rules.ValidationError, "invalid mrs zstd magic"
        ):
            build_rules._verify_file_contents(
                out, mrs_spec.output_path, mrs_spec, meta
            )
        text_spec = build_rules.spec_for_upstream_path("Clash/non_ip/lan.txt")
        text_target = out / text_spec.output_path
        text_target.parent.mkdir(parents=True, exist_ok=True)
        text_target.write_bytes(b"hello")
        with self.assertRaisesRegex(build_rules.ValidationError, "sha256 mismatch"):
            build_rules._verify_file_contents(
                out,
                text_spec.output_path,
                text_spec,
                {"bytes": 5, "sha256": "0" * 64},
            )

    def test_verify_dir_non_git_source_enforces_minimum_counts(self):
        fixture, base = self.build_compact()
        rel = "mihomo/domainset/apple_cdn.mrs"
        (base / rel).unlink()
        manifest = json.loads((base / "manifest.json").read_text())
        del manifest["files"][rel]
        del manifest["sha256"][rel]
        manifest["counts"]["mihomo_mrs"] -= 1
        manifest["counts"]["total"] -= 1
        (base / "manifest.json").write_text(json.dumps(manifest))
        (base / "index.html").write_text(build_rules._render_index(manifest))
        with self.assertRaisesRegex(build_rules.ValidationError, "below minimum"):
            build_rules.verify_dir(base)
        with self.assertRaisesRegex(build_rules.ValidationError, "below minimum"):
            build_rules.verify_dir(base, source_dir=fixture)


class ProcessAndRecoveryTests(HardeningCase):
    def test_run_mihomo_timeout_missing_version_and_no_output(self):
        sleep_bin = shutil.which("sleep")
        true_bin = shutil.which("true")
        self.assertIsNotNone(sleep_bin)
        self.assertIsNotNone(true_bin)
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            build_rules._run_mihomo([sleep_bin, "5"], timeout=0.05)
        with self.assertRaisesRegex(RuntimeError, "produced no version output"):
            build_rules._mihomo_version(true_bin)
        expected_line = subprocess.run(
            [MIHOMO, "-v"], capture_output=True, text=True, check=True
        ).stdout.splitlines()[0]
        self.assertEqual(build_rules._mihomo_version(MIHOMO), expected_line)
        work = self.case_dir / "work"
        work.mkdir()
        spec = build_rules.spec_for_upstream_path("Clash/domainset/apple_cdn.txt")
        mrs_path = self.case_dir / "out" / "apple_cdn.mrs"
        with self.assertRaisesRegex(RuntimeError, "produced no binary output"):
            build_rules._compile_mrs(
                spec, b"DOMAIN,example.com\n", (), true_bin, work, mrs_path
            )
        mrs_path.parent.mkdir(parents=True, exist_ok=True)
        mrs_path.write_bytes(b"")
        with self.assertRaisesRegex(RuntimeError, "produced no binary output"):
            build_rules._compile_mrs(
                spec, b"DOMAIN,example.com\n", (), true_bin, work, mrs_path
            )

    def test_collect_rule_rows_counts_commented_body_lines(self):
        lines = [
            "#####",
            "# header",
            "#####",
            "DOMAIN,example.com",
            "",
            "# note",
            "##### EOF #####",
        ]
        rows, body_count = build_rules._collect_rule_rows(lines, 2, "path")
        self.assertEqual(rows, ["DOMAIN,example.com"])
        self.assertEqual(body_count, 2)

    def test_prepare_stage_creates_parents_and_tolerates_existing(self):
        nested = self.case_dir / "a" / "b" / "dist"
        stage = build_rules._prepare_stage(nested)
        self.assertTrue(stage.is_dir())
        self.assertTrue(nested.parent.is_dir())
        stage2 = build_rules._prepare_stage(self.case_dir / "dist2")
        self.assertTrue(stage2.is_dir())
        self.assertEqual(stage2.parent, self.case_dir)

    def test_verify_mrs_decoded_rejects_empty_decoding(self):
        true_bin = shutil.which("true")
        self.assertIsNotNone(true_bin)
        work = self.case_dir / "work"
        work.mkdir()
        spec = build_rules.spec_for_upstream_path("Clash/domainset/apple_cdn.txt")
        stem = spec.upstream_path.replace("/", "_").replace(".", "_")
        (work / f"{stem}.decoded.txt").write_bytes(b"\n")
        with self.assertRaisesRegex(
            build_rules.ValidationError, "mihomo decoded no rows"
        ):
            build_rules._verify_mrs_decoded(
                spec, ("+.example.com",), true_bin, work, work / "unused.mrs"
            )

    def test_verify_mrs_decoded_rejects_more_rows_than_input(self):
        work = self.case_dir / "work"
        work.mkdir()
        source = work / "sample.txt"
        source.write_text("example.com\n", encoding="utf-8")
        mrs_path = work / "sample.mrs"
        subprocess.run(
            [
                MIHOMO,
                "convert-ruleset",
                "domain",
                "text",
                str(source),
                str(mrs_path),
            ],
            check=True,
        )
        spec = build_rules.spec_for_upstream_path("Clash/domainset/apple_cdn.txt")
        with self.assertRaisesRegex(
            build_rules.ValidationError, "mihomo decoded 1 rows from 0 input rows"
        ):
            build_rules._verify_mrs_decoded(spec, (), MIHOMO, work, mrs_path)
        with self.assertRaisesRegex(
            build_rules.ValidationError,
            r"mihomo round-trip mismatch: missing=\['other.com'\] extra=\['example.com'\]",
        ):
            build_rules._verify_mrs_decoded(
                spec, ("other.com",), MIHOMO, work, mrs_path
            )

    def test_install_stage_restore_and_cleanup_branches(self):
        out = self.case_dir / "dist"
        out.mkdir()
        (out / "old.txt").write_text("old", encoding="utf-8")
        backup = build_rules._backup_output(out)
        self.assertIsNotNone(backup)
        self.assertFalse(out.exists())
        missing_stage = self.case_dir / "missing-stage"
        with self.assertRaises(OSError):
            build_rules._install_stage(missing_stage, out, backup)
        self.assertEqual((out / "old.txt").read_text(encoding="utf-8"), "old")
        self.assertFalse(backup.exists())
        build_rules._restore_backup(out, None)
        build_rules._restore_backup(out, self.case_dir / "no-backup")

        stage = self.case_dir / "stage-ok"
        stage.mkdir()
        out_ok = self.case_dir / "dist-ok"
        build_rules._install_stage(stage, out_ok, self.case_dir / "no-backup")
        self.assertTrue(out_ok.is_dir())
        stage2 = self.case_dir / "stage-none"
        stage2.mkdir()
        out_none = self.case_dir / "dist-none"
        build_rules._install_stage(stage2, out_none, None)
        self.assertTrue(out_none.is_dir())

        stale_stage = self.case_dir / "stale-stage"
        stale_stage.mkdir()
        cleanup_out = self.case_dir / "cleanup-out"
        cleanup_out.mkdir()
        cleanup_backup = self.case_dir / "cleanup-backup"
        cleanup_backup.mkdir()
        build_rules._cleanup_failed_build(
            stale_stage, cleanup_out, cleanup_backup
        )
        self.assertFalse(stale_stage.exists())
        self.assertFalse(cleanup_backup.exists())

        kept_backup = self.case_dir / "kept-backup"
        kept_backup.mkdir()
        missing_out = self.case_dir / "missing-out"
        build_rules._cleanup_failed_build(
            self.case_dir / "no-stage", missing_out, kept_backup
        )
        self.assertTrue(kept_backup.exists())
        missing_backup = self.case_dir / "missing-backup"
        missing_backup.mkdir()
        build_rules._cleanup_failed_build(
            self.case_dir / "no-stage", missing_out, missing_backup
        )
        self.assertTrue(missing_backup.exists())
        build_rules._cleanup_failed_build(
            self.case_dir / "no-stage", missing_out, None
        )
        build_rules._cleanup_failed_build(
            self.case_dir / "no-stage",
            missing_out,
            self.case_dir / "no-backup-cleanup",
        )

        stage_file = self.case_dir / "stage-file"
        stage_file.write_text("x", encoding="utf-8")
        backup_file = self.case_dir / "backup-file"
        backup_file.write_text("x", encoding="utf-8")
        build_rules._cleanup_failed_build(stage_file, cleanup_out, backup_file)
        self.assertTrue(stage_file.exists())
        self.assertTrue(backup_file.exists())

    def test_main_build_command(self):
        fixture = create_compact_fixture(self.case_dir / "fixture")
        out = self.case_dir / "dist"
        code = build_rules.main(
            [
                "build",
                "--source-dir",
                str(fixture),
                "--mihomo",
                MIHOMO,
                "--out-dir",
                str(out),
                "--upstream-commit",
                TEST_COMMIT,
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue((out / "manifest.json").is_file())
        with contextlib.redirect_stderr(io.StringIO()):
            failed = build_rules.main(
                ["verify", "--out-dir", str(self.case_dir / "missing")]
            )
        self.assertEqual(failed, 1)

    def test_main_rejects_missing_required_arguments(self):
        fixture = create_compact_fixture(self.case_dir / "fixture")
        out = self.case_dir / "dist"
        cases = (
            [],
            ["build"],
            ["build", "--out-dir", str(out)],
            ["build", "--source-dir", str(fixture)],
            ["verify"],
        )
        for argv in cases:
            with (
                self.subTest(argv=argv),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                build_rules.main(argv)


if __name__ == "__main__":
    unittest.main()
