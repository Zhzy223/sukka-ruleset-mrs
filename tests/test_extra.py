import sys
import json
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
        ZSTD_MAGIC,
        TEST_COMMIT,
        MIHOMO,
        create_compact_fixture,
        replace_line,
        append_rule,
        rule_file_bytes,
    )
else:
    from test_build_rules import (
        DEPRECATED_BYTES,
        ZSTD_MAGIC,
        TEST_COMMIT,
        MIHOMO,
        create_compact_fixture,
        replace_line,
        append_rule,
        rule_file_bytes,
    )


def rewrite_manifest(dist: Path, manifest: dict) -> None:
    (dist / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


class ExtraTestCase(unittest.TestCase):
    def setUp(self):
        self.case_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.case_dir, ignore_errors=True)

    def make_compact_fixture(self, name: str = "fixture") -> Path:
        return create_compact_fixture(self.case_dir / name)

    def build(
        self,
        fixture: Path,
        name: str = "dist",
        *,
        upstream_commit: str | None = TEST_COMMIT,
    ):
        out = self.case_dir / name
        manifest = build_rules.build_rules(
            source_dir=fixture,
            mihomo=MIHOMO,
            out_dir=out,
            upstream_commit=upstream_commit,
        )
        return out, manifest


class LogicRuleValidationTests(unittest.TestCase):
    def test_url_delimiters_in_rule_names(self):
        for stem in ("bad?name", "bad#name", "bad%2fname", "bad\\name"):
            with self.subTest(stem=stem), self.assertRaises(build_rules.ValidationError):
                build_rules.spec_for_upstream_path(f"Clash/non_ip/{stem}.txt")

    def test_accepts_valid_logic_rule_and_flag_combinations(self):
        clash = build_rules.spec_for_upstream_path("Clash/non_ip/lan.txt")
        sr = build_rules.spec_for_upstream_path("List/non_ip/lan.conf")
        cases = (
            (
                clash,
                [
                    "AND,((DOMAIN,example.com),(PROCESS-NAME,curl))",
                    "OR,((DOMAIN,a.example),(DOMAIN,b.example),(DOMAIN,c.example))",
                    "NOT,((DOMAIN,blocked.example))",
                    "IP-CIDR,192.0.2.0/24,no-resolve",
                    "IP-CIDR6,2001:db8::/32,no-resolve",
                    "IP-ASN,AS13335,no-resolve",
                    "DST-PORT,443",
                    "SRC-PORT,1024-65535",
                    "GEOIP,CN,no-resolve",
                    "DOMAIN-WILDCARD,*.ads.example",
                    "DOMAIN-KEYWORD,adserver",
                ],
            ),
            (
                sr,
                [
                    "AND,((DOMAIN,api.onedrive.com),(PROCESS-NAME,*CloudMounter))",
                    "OR,((DOMAIN,a.example),(DOMAIN,b.example))",
                    "NOT,((DOMAIN,blocked.example))",
                    "IP-CIDR,10.0.0.0/8,no-resolve",
                    "IP-CIDR6,2001:db8::/32",
                    "IP-ASN,13335",
                    "USER-AGENT,AppleTV*",
                    "DEST-PORT,7680",
                    "SRC-IP,10.0.0.0/8",
                    "PROTOCOL,TCP",
                    r"URL-REGEX,^https://example\.com/",
                    "GEOIP,CN,no-resolve",
                    "PROCESS-NAME,curl",
                ],
            ),
        )
        for spec, rows in cases:
            with self.subTest(spec=spec.upstream_path):
                build_rules.validate_rows(spec, rows)

    def test_rejects_malformed_logic_rules(self):
        clash = build_rules.spec_for_upstream_path("Clash/non_ip/lan.txt")
        sr = build_rules.spec_for_upstream_path("List/non_ip/lan.conf")
        cases = (
            (clash, "AND,((DOMAIN,example.com))", "invalid operand count"),
            (
                clash,
                "NOT,((DOMAIN,a.example),(DOMAIN,b.example))",
                "invalid operand count",
            ),
            (
                clash,
                "AND,((AND,((DOMAIN,a.example),(DOMAIN,b.example))),(DOMAIN,c.example))",
                "malformed AND rule",
            ),
            (clash, "NOT,((DOMAIN,a.example)", "malformed NOT rule"),
            (
                clash,
                "OR,((DOMAIN,a.example),(REJECT,b.example))",
                "disallowed or unknown rule type",
            ),
            (
                sr,
                "AND,((DOMAIN,a.example),(DST-PORT,443))",
                "disallowed or unknown rule type",
            ),
            (
                clash,
                "AND,((DEST-PORT,443),(DOMAIN,a.example))",
                "disallowed or unknown rule type",
            ),
        )
        for spec, row, pattern in cases:
            with (
                self.subTest(row=row),
                self.assertRaisesRegex(build_rules.ValidationError, pattern),
            ):
                build_rules.validate_rows(spec, [row])

    def test_rejects_invalid_flags_and_values(self):
        clash = build_rules.spec_for_upstream_path("Clash/non_ip/lan.txt")
        sr = build_rules.spec_for_upstream_path("List/non_ip/lan.conf")
        cases = (
            (clash, "IP-CIDR,192.0.2.0/24,src", "unsupported IP-CIDR flag"),
            (clash, "IP-CIDR,192.0.2.0/33", "invalid CIDR"),
            (clash, "IP-CIDR,0.0.0.0/0", "zero prefix length"),
            (clash, "IP-CIDR6,192.0.2.0/24", "expected IPv6"),
            (sr, "IP-CIDR,2001:db8::/32", "expected IPv4"),
            (clash, "IP-ASN,AS", "malformed IP-ASN value"),
            (clash, "IP-ASN,13335,src", "unsupported IP-ASN flag"),
            (clash, "DST-PORT,0", "invalid port range"),
            (clash, "SRC-PORT,65536", "invalid port range"),
            (clash, "DST-PORT,90-80", "invalid port range"),
            (clash, "DST-PORT,http", "malformed DST-PORT rule"),
            (sr, "DEST-PORT,0-65536", "invalid port range"),
            (sr, "DST-PORT,443", "disallowed or unknown rule type"),
            (clash, "DEST-PORT,443", "disallowed or unknown rule type"),
            (sr, "SRC-IP,not-an-ip", "invalid source"),
            (sr, "SRC-IP,10.0.0.0/8,no-resolve", "invalid source"),
            (sr, "PROTOCOL,6", "invalid protocol"),
            (sr, "PROTOCOL,TCP,extra", "invalid protocol"),
            (clash, "GEOIP,CN,src", "unsupported GEOIP flag"),
            (clash, "GEOIP,,no-resolve", "malformed GEOIP rule"),
            (clash, "DOMAIN-KEYWORD,", "malformed DOMAIN-KEYWORD rule"),
            (clash, "DOMAIN-WILDCARD,*.bad!.example", "invalid domain"),
            (clash, "DOMAIN,.example.com", "invalid domain"),
            (clash, "DOMAIN,example..com", "invalid domain"),
            (sr, "USER-AGENT,", "malformed USER-AGENT rule"),
            (sr, "URL-REGEX,", "malformed URL-REGEX rule"),
            (clash, "DOMAIN,example.com,extra", "malformed DOMAIN rule"),
        )
        for spec, row, pattern in cases:
            with (
                self.subTest(row=row),
                self.assertRaisesRegex(build_rules.ValidationError, pattern),
            ):
                build_rules.validate_rows(spec, [row])

    def test_size_header_counts_comment_lines_not_blank_lines(self):
        upstream_path = "Clash/non_ip/lan.txt"
        valid_raw = rule_file_bytes(
            "Fixture", ["DOMAIN,example.com"], size=2, trailing_comments=("# note",)
        )
        parsed = build_rules.parse_and_validate_file(
            valid_raw, upstream_path=upstream_path
        )
        self.assertEqual(parsed.rule_count, 1)
        self.assertEqual(parsed.license, "AGPL-3.0")
        self.assertFalse(parsed.deprecated)

        too_large = rule_file_bytes(
            "Fixture", ["DOMAIN,example.com"], size=3, trailing_comments=("# note",)
        )
        with self.assertRaisesRegex(
            build_rules.ValidationError, "exceeds body line count 2"
        ):
            build_rules.parse_and_validate_file(too_large, upstream_path=upstream_path)

        blank_raw = valid_raw.replace(b"# note\n", b"\n# note\n")
        parsed_blank = build_rules.parse_and_validate_file(
            blank_raw, upstream_path=upstream_path
        )
        self.assertEqual(parsed_blank.rule_count, 1)

    def test_rejects_duplicate_headers_and_bad_eof(self):
        upstream_path = "Clash/non_ip/lan.txt"
        base = rule_file_bytes("Fixture", ["DOMAIN,example.com"])
        lines = base.decode("utf-8").splitlines()
        duplicate_license = lines[:5] + ["# License: AGPL 3.0"] + lines[5:]
        with self.assertRaisesRegex(
            build_rules.ValidationError, "exactly one # License header"
        ):
            build_rules.parse_and_validate_file(
                ("\n".join(duplicate_license) + "\n").encode("utf-8"),
                upstream_path=upstream_path,
            )
        duplicate_size = lines[:4] + ["# Size: 1"] + lines[4:]
        with self.assertRaisesRegex(
            build_rules.ValidationError, "exactly one valid # Size header"
        ):
            build_rules.parse_and_validate_file(
                ("\n".join(duplicate_size) + "\n").encode("utf-8"),
                upstream_path=upstream_path,
            )
        missing_bars = [
            line for line in lines if not re.fullmatch(r"#{3,}", line.strip())
        ]
        with self.assertRaisesRegex(build_rules.ValidationError, "missing header bars"):
            build_rules.parse_and_validate_file(
                ("\n".join(missing_bars) + "\n").encode("utf-8"),
                upstream_path=upstream_path,
            )
        bad_eof = lines[:-1] + ["################## EOF ################## "]
        with self.assertRaisesRegex(
            build_rules.ValidationError, "last line is not an EOF marker"
        ):
            build_rules.parse_and_validate_file(
                ("\n".join(bad_eof) + "\n").encode("utf-8"), upstream_path=upstream_path
            )

    def test_deprecated_file_without_rules_is_marked_deprecated(self):
        parsed = build_rules.parse_and_validate_file(
            DEPRECATED_BYTES, upstream_path="Clash/domainset/reject_sukka.txt"
        )
        self.assertTrue(parsed.deprecated)
        self.assertEqual(parsed.rows, ())
        self.assertEqual(parsed.rule_count, 0)
        self.assertIsNone(parsed.license)


class MrsEquivalenceTests(ExtraTestCase):
    def test_every_mrs_decodes_to_equivalent_coverage_including_adjacent_cidrs(self):
        fixture = self.make_compact_fixture()
        append_rule(fixture / "Clash/ip/china_ip.txt", "1.1.9.0/24")
        out, manifest = self.build(fixture)
        mrs_paths = sorted(path for path in manifest["files"] if path.endswith(".mrs"))
        self.assertEqual(len(mrs_paths), 12)
        self.assertEqual(manifest["files"]["mihomo/ip/china_ip.mrs"]["rule_count"], 3)
        for rel in mrs_paths:
            with self.subTest(file=rel):
                meta = manifest["files"][rel]
                data = (out / rel).read_bytes()
                self.assertTrue(data.startswith(ZSTD_MAGIC), rel)
                source_raw = (fixture / meta["upstream_path"]).read_bytes()
                parsed = build_rules.parse_and_validate_file(
                    source_raw, upstream_path=meta["upstream_path"]
                )
                decoded = (
                    self.case_dir
                    / f"decoded-{Path(rel).parent.name}-{Path(rel).stem}.txt"
                )
                subprocess.run(
                    [
                        MIHOMO,
                        "convert-ruleset",
                        meta["behavior"],
                        "mrs",
                        str(out / rel),
                        str(decoded),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                decoded_rows = [
                    line.strip()
                    for line in decoded.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                expected = {row.lower() for row in parsed.rows}
                actual = {row.lower() for row in decoded_rows}
                if expected != actual:
                    expected = build_rules._coverage(meta["behavior"], expected)
                    actual = build_rules._coverage(meta["behavior"], actual)
                self.assertEqual(actual, expected, rel)
                self.assertLessEqual(len(decoded_rows), len(parsed.rows), rel)
        coverage = build_rules._coverage(
            "ipcidr", {"1.1.8.0/24", "1.2.4.0/24", "1.1.9.0/24"}
        )
        self.assertEqual(coverage, {"1.1.8.0/23", "1.2.4.0/24"})


class FailureRecoveryTests(ExtraTestCase):
    def test_failed_validation_rebuild_preserves_previous_output(self):
        fixture = self.make_compact_fixture()
        out, original = self.build(fixture)
        before = {
            path.relative_to(out).as_posix(): path.read_bytes()
            for path in out.rglob("*")
            if path.is_file()
        }
        replace_line(
            fixture / "Clash/non_ip/lan.txt", "DOMAIN-SUFFIX,lan", "DOMAIN,bad!domain"
        )
        with self.assertRaisesRegex(build_rules.ValidationError, "invalid domain"):
            build_rules.build_rules(
                source_dir=fixture,
                mihomo=MIHOMO,
                out_dir=out,
                upstream_commit=TEST_COMMIT,
            )
        after = {
            path.relative_to(out).as_posix(): path.read_bytes()
            for path in out.rglob("*")
            if path.is_file()
        }
        self.assertEqual(after, before)
        self.assertEqual(build_rules.verify_dir(out), original)
        leftovers = [
            p.name for p in out.parent.iterdir() if p.name.startswith(f".{out.name}.")
        ]
        self.assertEqual(leftovers, [])

    def test_mid_build_failure_keeps_existing_output_and_cleans_stage(self):
        false_bin = shutil.which("false")
        if false_bin is None:
            self.skipTest("false executable not available")
        fixture = self.make_compact_fixture()
        out, original = self.build(fixture)
        before = {
            path.relative_to(out).as_posix(): path.read_bytes()
            for path in out.rglob("*")
            if path.is_file()
        }
        with self.assertRaisesRegex(RuntimeError, "command failed"):
            build_rules.build_rules(
                source_dir=fixture,
                mihomo=false_bin,
                out_dir=out,
                upstream_commit=TEST_COMMIT,
            )
        after = {
            path.relative_to(out).as_posix(): path.read_bytes()
            for path in out.rglob("*")
            if path.is_file()
        }
        self.assertEqual(after, before)
        self.assertEqual(build_rules.verify_dir(out), original)
        leftovers = [
            p.name for p in out.parent.iterdir() if p.name.startswith(f".{out.name}.")
        ]
        self.assertEqual(leftovers, [])

    def test_failed_initial_build_leaves_no_output_or_staging(self):
        false_bin = shutil.which("false")
        if false_bin is None:
            self.skipTest("false executable not available")
        fixture = self.make_compact_fixture()
        out = self.case_dir / "fresh-dist"
        with self.assertRaisesRegex(RuntimeError, "command failed"):
            build_rules.build_rules(
                source_dir=fixture,
                mihomo=false_bin,
                out_dir=out,
                upstream_commit=TEST_COMMIT,
            )
        self.assertFalse(out.exists())
        leftovers = [
            p.name for p in self.case_dir.iterdir() if p.name.startswith(".fresh-dist.")
        ]
        self.assertEqual(leftovers, [])

    def test_output_path_that_is_a_file_is_not_replaced(self):
        fixture = self.make_compact_fixture()
        out = self.case_dir / "existing-file"
        out.write_text("keep me\n", encoding="utf-8")
        with self.assertRaisesRegex(build_rules.ValidationError, "not a directory"):
            build_rules.build_rules(
                source_dir=fixture,
                mihomo=MIHOMO,
                out_dir=out,
                upstream_commit=TEST_COMMIT,
            )
        self.assertEqual(out.read_text(encoding="utf-8"), "keep me\n")
        leftovers = [
            p.name
            for p in self.case_dir.iterdir()
            if p.name.startswith(".existing-file.")
        ]
        self.assertEqual(leftovers, [])

    def test_rebuild_replaces_output_cleans_leftovers_and_normalizes_empty_commit(self):
        fixture = self.make_compact_fixture()
        out, first = self.build(fixture)
        old_sha = first["files"]["mihomo/non_ip/lan.txt"]["sha256"]
        replace_line(
            fixture / "Clash/non_ip/lan.txt",
            "DOMAIN-SUFFIX,lan",
            "DOMAIN-SUFFIX,lan-new",
        )
        second = build_rules.build_rules(
            source_dir=fixture, mihomo=MIHOMO, out_dir=out, upstream_commit=""
        )
        build_rules.verify_dir(out)
        self.assertNotEqual(old_sha, second["files"]["mihomo/non_ip/lan.txt"]["sha256"])
        self.assertIn(
            "DOMAIN-SUFFIX,lan-new",
            (out / "mihomo/non_ip/lan.txt").read_text(encoding="utf-8"),
        )
        self.assertIsNone(second["upstream_commit"])
        self.assertIn("(not set)", (out / "index.html").read_text(encoding="utf-8"))
        leftovers = [
            p.name for p in out.parent.iterdir() if p.name.startswith(f".{out.name}.")
        ]
        self.assertEqual(leftovers, [])


class VerifyManifestTests(ExtraTestCase):
    def test_verify_rejects_inconsistent_manifest_and_nonempty_nojekyll(self):
        fixture = self.make_compact_fixture()
        base, _ = self.build(fixture)
        manifest_bytes = (base / "manifest.json").read_bytes()

        def fresh(name: str) -> Path:
            dist = self.case_dir / name
            shutil.copytree(base, dist)
            return dist

        dist = fresh("conflict")
        manifest = json.loads(manifest_bytes)
        rel = "mihomo/non_ip/lan.txt"
        manifest["sha256"][rel] = "0" * 64
        rewrite_manifest(dist, manifest)
        with self.assertRaisesRegex(build_rules.ValidationError, "conflicting sha256"):
            build_rules.verify_dir(dist)

        dist = fresh("meta")
        manifest = json.loads(manifest_bytes)
        manifest["files"][rel]["extra"] = True
        rewrite_manifest(dist, manifest)
        with self.assertRaisesRegex(build_rules.ValidationError, "malformed metadata"):
            build_rules.verify_dir(dist)

        dist = fresh("path")
        manifest = json.loads(manifest_bytes)
        old_key = "sr/non_ip/lan.conf"
        new_key = "sr/non_ip/../evil.conf"
        manifest["sha256"][new_key] = manifest["sha256"].pop(old_key)
        manifest["files"][new_key] = manifest["files"].pop(old_key)
        rewrite_manifest(dist, manifest)
        with self.assertRaisesRegex(
            build_rules.ValidationError, "invalid published path"
        ):
            build_rules.verify_dir(dist)

        dist = fresh("counts")
        manifest = json.loads(manifest_bytes)
        manifest["counts"]["total"] += 1
        rewrite_manifest(dist, manifest)
        with self.assertRaisesRegex(build_rules.ValidationError, "counts mismatch"):
            build_rules.verify_dir(dist)

        dist = fresh("keys")
        manifest = json.loads(manifest_bytes)
        del manifest["sha256"][rel]
        rewrite_manifest(dist, manifest)
        with self.assertRaisesRegex(build_rules.ValidationError, "keys do not match"):
            build_rules.verify_dir(dist)

        dist = fresh("nojekyll")
        (dist / ".nojekyll").write_bytes(b"x")
        with self.assertRaisesRegex(build_rules.ValidationError, "must be empty"):
            build_rules.verify_dir(dist)


if __name__ == "__main__":
    unittest.main()
