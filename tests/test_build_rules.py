import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import build_rules


UPSTREAM_DIR = Path(os.environ.get("UPSTREAM_DIR", "_upstream")).resolve()
MIHOMO = os.environ.get("MIHOMO", "mihomo")
TEST_COMMIT = "0123456789abcdef0123456789abcdef01234567"
TEST_RUN_DIR = REPO_ROOT.parent / f".test-run-{os.getpid()}-{uuid.uuid4().hex[:8]}"
TEST_RUN_DIR.mkdir(parents=True, exist_ok=True)

EXPECTED_TARGETS = {
    "mihomo/domainset/apple_cdn.mrs": ("Clash/domainset/apple_cdn.txt", "AGPL-3.0"),
    "sr/domainset/apple_cdn.conf": ("List/domainset/apple_cdn.conf", "AGPL-3.0"),
    "mihomo/non_ip/lan.txt": ("Clash/non_ip/lan.txt", "AGPL-3.0"),
    "sr/non_ip/lan.conf": ("List/non_ip/lan.conf", "AGPL-3.0"),
    "mihomo/non_ip/apple_cn.txt": ("Clash/non_ip/apple_cn.txt", "AGPL-3.0"),
    "sr/non_ip/apple_cn.conf": ("List/non_ip/apple_cn.conf", "AGPL-3.0"),
    "mihomo/non_ip/domestic.txt": ("Clash/non_ip/domestic.txt", "AGPL-3.0"),
    "sr/non_ip/domestic.conf": ("List/non_ip/domestic.conf", "AGPL-3.0"),
    "mihomo/ip/lan.txt": ("Clash/ip/lan.txt", "AGPL-3.0"),
    "mihomo/ip/domestic.txt": ("Clash/ip/domestic.txt", "AGPL-3.0"),
    "mihomo/ip/china_ip.mrs": ("Clash/ip/china_ip.txt", "CC BY-SA 2.0"),
    "mihomo/ip/china_ip_ipv6.mrs": ("Clash/ip/china_ip_ipv6.txt", "CC BY-SA 2.0"),
}
REQUIRED_UPSTREAM_PATHS = sorted({source for source, _ in EXPECTED_TARGETS.values()})
SR_SOURCE_PATHS = sorted(
    {source for target, (source, _) in EXPECTED_TARGETS.items() if target.startswith("sr/")}
)
SR_TARGET_PATHS = sorted(target for target in EXPECTED_TARGETS if target.startswith("sr/"))


def tearDownModule():
    shutil.rmtree(TEST_RUN_DIR, ignore_errors=True)


def count_rules(path: Path) -> int:
    return sum(
        1
        for line in path.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    )


def replace_line(path: Path, old_line: str, new_line: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    if old_line not in lines:
        raise ValueError(f"line not found in {path}: {old_line!r}")
    lines[lines.index(old_line)] = new_line
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def append_rule(path: Path, rule: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    updated = False
    for index, line in enumerate(lines[:8]):
        match = re.fullmatch(r"# Size: (\d+)", line.strip())
        if match:
            lines[index] = f"# Size: {int(match.group(1)) + 1}"
            updated = True
            break
    if not updated:
        raise ValueError(f"size header not found in {path}")
    lines.insert(len(lines) - 1, rule)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def remove_last_line(path: Path) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")


def pad_before_eof(path: Path, extra_bytes: int) -> None:
    if extra_bytes < 2:
        raise ValueError("padding must be at least 2 bytes")
    lines = path.read_text(encoding="utf-8").splitlines()
    comment_length = extra_bytes - 1
    lines.insert(len(lines) - 1, "#" + "x" * (comment_length - 1))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def mihomo_version() -> str:
    proc = subprocess.run([MIHOMO, "-v"], capture_output=True, text=True, check=True)
    output = proc.stdout.strip() or proc.stderr.strip()
    return output.splitlines()[0]


class BuildTestCase(unittest.TestCase):
    def setUp(self):
        self.case_dir = Path(tempfile.mkdtemp(dir=TEST_RUN_DIR))
        self.addCleanup(shutil.rmtree, self.case_dir, ignore_errors=True)

    def make_fixture(self, name: str = "upstream") -> Path:
        fixture = self.case_dir / name
        for rel in REQUIRED_UPSTREAM_PATHS:
            destination = fixture / rel
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(UPSTREAM_DIR / rel, destination)
        return fixture

    def build(self, fixture: Path, name: str = "dist") -> tuple[Path, dict]:
        out = self.case_dir / name
        manifest = build_rules.build_rules(
            source_dir=fixture,
            mihomo=MIHOMO,
            out_dir=out,
            upstream_commit=TEST_COMMIT,
        )
        return out, manifest

    def assert_rejected(self, fixture: Path, pattern: str | None = None) -> None:
        out = self.case_dir / "out"
        with self.assertRaises(build_rules.ValidationError) as ctx:
            build_rules.build_rules(
                source_dir=fixture,
                mihomo=MIHOMO,
                out_dir=out,
                upstream_commit=TEST_COMMIT,
            )
        if pattern is not None:
            self.assertRegex(str(ctx.exception), pattern)
        self.assertFalse(out.exists())


class FullBuildTests(BuildTestCase):
    def test_full_build_verify_determinism_and_preservation(self):
        upstream = UPSTREAM_DIR
        self.assertTrue(upstream.is_dir(), f"UPSTREAM_DIR not found: {upstream}")
        dist_a, manifest = self.build(upstream, "dist-a")
        verified = build_rules.verify_dir(dist_a)
        self.assertEqual(verified["sha256"], manifest["sha256"])
        dist_b, manifest_b = self.build(upstream, "dist-b")
        build_rules.verify_dir(dist_b)

        expected_files = set(EXPECTED_TARGETS) | {"manifest.json", "index.html", ".nojekyll"}
        files_a = {p.relative_to(dist_a).as_posix() for p in dist_a.rglob("*") if p.is_file()}
        files_b = {p.relative_to(dist_b).as_posix() for p in dist_b.rglob("*") if p.is_file()}
        self.assertEqual(files_a, expected_files)
        self.assertEqual(files_b, expected_files)
        for rel in sorted(expected_files):
            self.assertEqual((dist_a / rel).read_bytes(), (dist_b / rel).read_bytes(), rel)
        self.assertEqual(manifest, manifest_b)
        self.assertEqual((dist_a / ".nojekyll").read_bytes(), b"")

        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["upstream_repo"], "https://github.com/SukkaLab/ruleset.skk.moe")
        self.assertEqual(manifest["upstream_commit"], TEST_COMMIT)
        self.assertEqual(
            manifest["builder_sha256"],
            hashlib.sha256((REPO_ROOT / "build_rules.py").read_bytes()).hexdigest(),
        )
        self.assertEqual(manifest["mihomo_version"], mihomo_version())
        mobile_total = sum((dist_a / target).stat().st_size for target in SR_TARGET_PATHS)
        self.assertEqual(manifest["mobile_total_bytes"], mobile_total)
        self.assertGreaterEqual(mobile_total, 20_000)
        self.assertLessEqual(mobile_total, 50_000)

        self.assertEqual(set(manifest["sha256"]), set(EXPECTED_TARGETS))
        self.assertEqual(set(manifest["files"]), set(EXPECTED_TARGETS))
        for rel, (source_rel, license_id) in EXPECTED_TARGETS.items():
            data = (dist_a / rel).read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            self.assertEqual(manifest["sha256"][rel], digest, rel)
            meta = manifest["files"][rel]
            self.assertEqual(
                set(meta), {"bytes", "rule_count", "license", "upstream_path", "sha256"}
            )
            self.assertEqual(meta["bytes"], len(data), rel)
            self.assertEqual(meta["sha256"], digest, rel)
            self.assertEqual(meta["license"], license_id, rel)
            self.assertEqual(meta["upstream_path"], source_rel, rel)
            self.assertEqual(meta["rule_count"], count_rules(upstream / source_rel), rel)
            if rel.endswith(".mrs"):
                self.assertTrue(data.startswith(b"\x28\xb5\x2f\xfd"), rel)
                self.assertNotEqual(data, (upstream / source_rel).read_bytes(), rel)
            else:
                self.assertEqual(data, (upstream / source_rel).read_bytes(), rel)
                text = data.decode("utf-8")
                self.assertIn("# License:", text, rel)
                self.assertIn("# Homepage: https://ruleset.skk.moe", text, rel)
                self.assertIn("# GitHub: https://github.com/SukkaW/Surge", text, rel)
                self.assertIn("# $content-hash-v1$:", text, rel)
                self.assertIn("7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe", text, rel)
                expected_license_line = (
                    "# License: AGPL 3.0" if license_id == "AGPL-3.0" else "# License: CC BY-SA 2.0"
                )
                self.assertIn(expected_license_line, text, rel)

        index_text = (dist_a / "index.html").read_text(encoding="utf-8")
        self.assertIn("<!DOCTYPE html>", index_text)
        self.assertIn("<title>sukka-ruleset-mrs</title>", index_text)
        for needle in (
            "https://skk.moe",
            "https://github.com/SukkaW/Surge",
            "https://github.com/SukkaLab/ruleset.skk.moe",
            "https://github.com/Zhzy223/sukka-ruleset-mrs",
            "AGPL-3.0",
            "CC BY-SA 2.0",
            TEST_COMMIT,
            manifest["mihomo_version"],
            str(mobile_total),
        ):
            self.assertIn(needle, index_text)
        for rel in EXPECTED_TARGETS:
            self.assertIn(f'href="{rel}"', index_text)
        self.assertIn('href="manifest.json"', index_text)
        self.assertNotIn("<script", index_text.lower())
        self.assertNotIn('rel="stylesheet"', index_text.lower())


class VerifyDirectoryTests(BuildTestCase):
    def built_dist(self) -> Path:
        fixture = self.make_fixture()
        out, _ = self.build(fixture)
        return out

    def test_verify_allows_license_and_notice(self):
        dist = self.built_dist()
        shutil.copyfile(REPO_ROOT / "LICENSE", dist / "LICENSE")
        (dist / "NOTICE").write_text("notice\n", encoding="utf-8")
        build_rules.verify_dir(dist)

    def test_verify_detects_tampered_file_bytes(self):
        dist = self.built_dist()
        target = dist / "mihomo/non_ip/lan.txt"
        target.write_bytes(target.read_bytes() + b"# tampered\n")
        with self.assertRaisesRegex(build_rules.ValidationError, "mismatch"):
            build_rules.verify_dir(dist)

    def test_verify_detects_missing_files(self):
        base = self.built_dist()
        for index, rel in enumerate(
            (
                "mihomo/domainset/apple_cdn.mrs",
                "sr/non_ip/domestic.conf",
                "manifest.json",
                "index.html",
                ".nojekyll",
            )
        ):
            with self.subTest(file=rel):
                copy = self.case_dir / f"missing-{index}"
                shutil.copytree(base, copy)
                (copy / rel).unlink()
                with self.assertRaises(build_rules.ValidationError):
                    build_rules.verify_dir(copy)

    def test_verify_detects_extra_rule_file(self):
        dist = self.built_dist()
        extra = dist / "mihomo/ip/extra.txt"
        extra.write_text("DOMAIN,example.com\n", encoding="utf-8")
        with self.assertRaisesRegex(build_rules.ValidationError, "unexpected extra files"):
            build_rules.verify_dir(dist)


class ValidationRejectionTests(BuildTestCase):
    def test_rejects_missing_title(self):
        fixture = self.make_fixture()
        replace_line(
            fixture / "Clash/non_ip/apple_cn.txt",
            "# Sukka's Ruleset - Apple China Special Domains",
            "# Wrong Title",
        )
        self.assert_rejected(fixture, r"missing title line")

    def test_rejects_bad_size_header(self):
        fixture = self.make_fixture()
        replace_line(fixture / "Clash/non_ip/lan.txt", "# Size: 50", "# Size: 49")
        self.assert_rejected(fixture, r"# Size 49 does not match rule count 50")

    def test_rejects_missing_eof(self):
        fixture = self.make_fixture()
        remove_last_line(fixture / "Clash/non_ip/lan.txt")
        self.assert_rejected(fixture, r"EOF")

    def test_rejects_duplicate_rows(self):
        fixture = self.make_fixture()
        append_rule(fixture / "Clash/non_ip/lan.txt", "DOMAIN,unifi")
        self.assert_rejected(fixture, r"duplicate rule rows")

    def test_rejects_disallowed_rule_types(self):
        for index, rule in enumerate(
            ("REJECT,example.com", "RULE-SET,Sukka", "PROCESS-NAME,curl", "UNKNOWN,example.com")
        ):
            with self.subTest(rule=rule):
                fixture = self.make_fixture(f"fixture-{index}")
                append_rule(fixture / "Clash/non_ip/lan.txt", rule)
                self.assert_rejected(fixture, r"disallowed or unknown rule type")

    def test_rejects_user_agent_in_clash_text(self):
        fixture = self.make_fixture()
        append_rule(fixture / "Clash/non_ip/domestic.txt", "USER-AGENT,TeslaMap")
        self.assert_rejected(fixture, r"USER-AGENT is only allowed in List")

    def test_rejects_ip_rules_outside_ip_sets(self):
        fixture = self.make_fixture()
        append_rule(fixture / "Clash/non_ip/lan.txt", "IP-CIDR,10.0.0.0/8")
        self.assert_rejected(fixture, r"only allowed in ip/")

    def test_rejects_wrong_ip_family(self):
        cases = (
            ("Clash/ip/china_ip.txt", "1.1.8.0/24", "2001:db8::/32", r"expected IPv4"),
            ("Clash/ip/china_ip_ipv6.txt", "2001:250::/30", "10.0.0.0/8", r"expected IPv6"),
            (
                "Clash/ip/domestic.txt",
                "IP-CIDR,140.205.1.0/24,no-resolve",
                "IP-CIDR,2001:db8::/32,no-resolve",
                r"expected IPv4",
            ),
            ("Clash/ip/lan.txt", "IP-CIDR6,fc00::/7", "IP-CIDR6,10.0.0.0/8", r"expected IPv6"),
        )
        for index, (rel, old_line, new_line, pattern) in enumerate(cases):
            with self.subTest(rel=rel, new_line=new_line):
                fixture = self.make_fixture(f"fixture-{index}")
                replace_line(fixture / rel, old_line, new_line)
                self.assert_rejected(fixture, pattern)

    def test_rejects_zero_prefix_length(self):
        cases = (
            ("Clash/ip/china_ip.txt", "1.1.8.0/24", "0.0.0.0/0"),
            ("Clash/ip/china_ip_ipv6.txt", "2001:250::/30", "::/0"),
            ("Clash/ip/lan.txt", "IP-CIDR,0.0.0.0/8", "IP-CIDR,0.0.0.0/0"),
        )
        for index, (rel, old_line, new_line) in enumerate(cases):
            with self.subTest(rel=rel, new_line=new_line):
                fixture = self.make_fixture(f"fixture-{index}")
                replace_line(fixture / rel, old_line, new_line)
                self.assert_rejected(fixture, r"zero prefix length")

    def test_rejects_invalid_domain_over_253_chars(self):
        long_domain = ".".join(["a" * 63] * 4)
        self.assertGreater(len(long_domain), 253)
        cases = (
            ("List/domainset/apple_cdn.conf", "." + long_domain),
            ("Clash/domainset/apple_cdn.txt", "+." + long_domain),
        )
        for index, (rel, rule) in enumerate(cases):
            with self.subTest(rel=rel):
                fixture = self.make_fixture(f"fixture-{index}")
                append_rule(fixture / rel, rule)
                self.assert_rejected(fixture, r"253")

    def test_rejects_dual_client_parity_mismatch(self):
        cases = (
            (
                "Clash/domainset/apple_cdn.txt",
                "+.xp.apple.com",
                "+.xp.apple.org",
                r"domainset/apple_cdn: List/Clash parity mismatch",
            ),
            (
                "List/domainset/apple_cdn.conf",
                ".xp.apple.com",
                ".xp.apple.org",
                r"domainset/apple_cdn: List/Clash parity mismatch",
            ),
            (
                "Clash/non_ip/lan.txt",
                "DOMAIN,unifi",
                "DOMAIN,unifi2",
                r"non_ip/lan: List/Clash parity mismatch",
            ),
            (
                "List/non_ip/lan.conf",
                "DOMAIN,unifi",
                "DOMAIN,unifi2",
                r"non_ip/lan: List/Clash parity mismatch",
            ),
        )
        for index, (rel, old_line, new_line, pattern) in enumerate(cases):
            with self.subTest(rel=rel):
                fixture = self.make_fixture(f"fixture-{index}")
                replace_line(fixture / rel, old_line, new_line)
                self.assert_rejected(fixture, pattern)

    def test_rejects_mobile_size_budget_violation(self):
        fixture = self.make_fixture()
        total = sum((fixture / source).stat().st_size for source in SR_SOURCE_PATHS)
        self.assertGreaterEqual(total, 20_000)
        self.assertLessEqual(total, 50_000)
        pad_before_eof(fixture / "List/non_ip/domestic.conf", 50_001 - total)
        padded_total = sum((fixture / source).stat().st_size for source in SR_SOURCE_PATHS)
        self.assertEqual(padded_total, 50_001)
        self.assert_rejected(fixture, r"mobile sr/\*\.conf total 50001 bytes outside")


class MobileBudgetTests(unittest.TestCase):
    def test_constants_and_exact_boundaries(self):
        self.assertEqual(build_rules.MOBILE_MIN_BYTES, 20_000)
        self.assertEqual(build_rules.MOBILE_MAX_BYTES, 50_000)
        build_rules.validate_mobile_budget(20_000)
        build_rules.validate_mobile_budget(50_000)
        for total in (19_999, 50_001):
            with self.subTest(total=total):
                with self.assertRaises(build_rules.ValidationError):
                    build_rules.validate_mobile_budget(total)


if __name__ == "__main__":
    unittest.main()
