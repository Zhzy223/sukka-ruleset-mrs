import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).absolute().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import build_rules


UPSTREAM_DIR = Path(os.environ.get("UPSTREAM_DIR", "_upstream")).resolve()
MIHOMO = os.environ.get("MIHOMO", "mihomo")
TEST_COMMIT = "0123456789abcdef0123456789abcdef01234567"
TEST_RUN_DIR = REPO_ROOT.parent / f".test-run-{os.getpid()}-{uuid.uuid4().hex[:8]}"

SKIPPED_DEPRECATED = [
    "Clash/domainset/reject_sukka.txt",
    "Clash/non_ip/apple_cdn.txt",
    "Clash/non_ip/global_plus.txt",
    "List/domainset/reject_sukka.conf",
    "List/non_ip/apple_cdn.conf",
    "List/non_ip/global_plus.conf",
]
WATERMARK = "7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
LONG_DOMAIN = ".".join(["a" * 63] * 4)

CLASH_DOMSET_NAMES = (
    "apple_cdn",
    "cdn",
    "clash_fake_ip_filter",
    "download",
    "game-download",
    "icloud_private_relay",
    "reject",
    "reject_extra",
    "reject_phishing",
    "speedtest",
)
LIST_DOMSET_NAMES = (
    "apple_cdn",
    "cdn",
    "download",
    "game-download",
    "icloud_private_relay",
    "reject",
    "reject_extra",
    "reject_phishing",
    "speedtest",
)


def setUpModule():
    TEST_RUN_DIR.mkdir()


def tearDownModule():
    shutil.rmtree(TEST_RUN_DIR, ignore_errors=True)


def count_rules(path: Path) -> int:
    return sum(
        1
        for line in path.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    )


def mihomo_version() -> str:
    proc = subprocess.run([MIHOMO, "-v"], capture_output=True, text=True, check=True)
    output = proc.stdout.strip() or proc.stderr.strip()
    return output.splitlines()[0]


def source_license_id(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines()[:10]:
        match = re.fullmatch(r"# License: (.+)", line.strip())
        if match:
            raw = match.group(1).strip()
            if raw == "AGPL 3.0":
                return "AGPL-3.0"
            if raw == "CC BY-SA 2.0":
                return "CC BY-SA 2.0"
            raise ValueError(f"unknown license in {path}: {raw!r}")
    raise ValueError(f"license not found in {path}")


def is_deprecated_source(path: Path) -> bool:
    lines = path.read_text(encoding="utf-8").splitlines()
    if not any(line.strip() == "# Sukka's Ruleset - Deprecated" for line in lines[:4]):
        return False
    return not any(
        line.strip() and not line.strip().startswith("#") for line in lines
    )


def expected_upstream_mapping(upstream: Path) -> dict[str, tuple[str, str, str]]:
    mapping: dict[str, tuple[str, str, str]] = {}
    for path in sorted((upstream / "Clash" / "domainset").glob("*.txt")):
        if is_deprecated_source(path):
            continue
        mapping[f"mihomo/domainset/{path.stem}.mrs"] = (
            f"Clash/domainset/{path.name}",
            "domain",
            "mrs",
        )
    for stem in ("china_ip", "china_ip_ipv6"):
        path = upstream / "Clash" / "ip" / f"{stem}.txt"
        mapping[f"mihomo/ip/{stem}.mrs"] = (
            f"Clash/ip/{stem}.txt",
            "ipcidr",
            "mrs",
        )
    for layer in ("non_ip", "ip"):
        for path in sorted((upstream / "Clash" / layer).glob("*.txt")):
            if layer == "ip" and path.stem in ("china_ip", "china_ip_ipv6"):
                continue
            if is_deprecated_source(path):
                continue
            mapping[f"mihomo/{layer}/{path.name}"] = (
                f"Clash/{layer}/{path.name}",
                "classical",
                "text",
            )
    for layer in ("domainset", "non_ip", "ip"):
        for path in sorted((upstream / "List" / layer).glob("*.conf")):
            if is_deprecated_source(path):
                continue
            behavior = "domain-set" if layer == "domainset" else "rule-set"
            mapping[f"sr/{layer}/{path.name}"] = (
                f"List/{layer}/{path.name}",
                behavior,
                "conf",
            )
    return mapping


def replace_line(path: Path, old_line: str, new_line: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    if old_line not in lines:
        raise ValueError(f"line not found in {path}: {old_line!r}")
    lines[lines.index(old_line)] = new_line
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def remove_line(path: Path, line: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    if line not in lines:
        raise ValueError(f"line not found in {path}: {line!r}")
    lines.remove(line)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def replace_title(path: Path, new_line: str = "# Wrong Title") -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines[:4]):
        if line.strip().startswith("# Sukka's Ruleset - "):
            lines[index] = new_line
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return
    raise ValueError(f"title not found in {path}")


def replace_license(path: Path, new_line: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines[:10]):
        if line.strip().startswith("# License:"):
            lines[index] = new_line
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return
    raise ValueError(f"license line not found in {path}")


def replace_size(path: Path, new_size: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines[:10]):
        if re.fullmatch(r"# Size: \d+", line.strip()):
            lines[index] = f"# Size: {new_size}"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return
    raise ValueError(f"size header not found in {path}")


def append_rule(path: Path, rule: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    updated = False
    for index, line in enumerate(lines[:10]):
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


def rule_file_bytes(
    title: str,
    rows: list[str],
    *,
    license_line: str = "# License: AGPL 3.0",
    size: int | None = None,
    trailing_comments: tuple[str, ...] = (),
) -> bytes:
    header = [
        "#########################################",
        f"# Sukka's Ruleset - {title}",
        "# Last Updated: 2026-01-01T00:00:00.000Z",
        f"# Size: {len(rows) if size is None else size}",
        license_line,
        "# Homepage: https://ruleset.skk.moe",
        "# GitHub: https://github.com/SukkaW/Surge",
        "#",
        "# $content-hash-v1$:fixturehash",
        "#########################################",
    ]
    lines = (
        header
        + rows
        + list(trailing_comments)
        + ["################## EOF ##################"]
    )
    return ("\n".join(lines) + "\n").encode("utf-8")


DEPRECATED_BYTES = (
    "#########################################\n"
    "# Sukka's Ruleset - Deprecated\n"
    "# This file has been merged\n"
    "################## EOF ##################\n"
).encode("utf-8")


def create_compact_fixture(fixture: Path) -> Path:
    fixture.mkdir(parents=True, exist_ok=True)

    def write(relative_path: str, data: bytes) -> None:
        destination = fixture / relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)

    for name in CLASH_DOMSET_NAMES:
        if name == "speedtest":
            rows = [WATERMARK, "this_ruleset_is_made_by_sukkaw.ruleset.skk.moe", WATERMARK, "example.com"]
        else:
            rows = [f"+.{name}.example", f"{name}.example.org"]
        write(
            f"Clash/domainset/{name}.txt",
            rule_file_bytes(f"Fixture {name}", rows),
        )

    write(
        "Clash/ip/china_ip.txt",
        rule_file_bytes(
            "Mainland China IPv4 CIDR",
            ["1.1.8.0/24", "1.2.4.0/24"],
            license_line="# License: CC BY-SA 2.0",
        ),
    )
    write(
        "Clash/ip/china_ip_ipv6.txt",
        rule_file_bytes(
            "Mainland China IPv6 CIDR",
            ["2001:250::/30", "2001:254::/33"],
            license_line="# License: CC BY-SA 2.0",
        ),
    )

    clash_ip_specials = {
        "domestic.txt": ["DOMAIN,cn-ip.example", "IP-CIDR,140.205.1.0/24,no-resolve"],
        "lan.txt": ["DOMAIN,lan-ip.example", "IP-CIDR,10.0.0.0/8"],
        "stream_biliintl.txt": [
            "DOMAIN,this_ruleset_is_made_by_sukkaw.ruleset.skk.moe"
        ],
    }
    for name, rows in clash_ip_specials.items():
        write(f"Clash/ip/{name}", rule_file_bytes(f"Fixture {name}", rows))
    for index in range(17):
        rows = (
            ["IP-CIDR,192.0.2.0/24,no-resolve"]
            if index % 2 == 0
            else ["IP-CIDR6,2001:db8:100::/48,no-resolve"]
        )
        write(
            f"Clash/ip/ipclass_{index:02d}.txt",
            rule_file_bytes(f"Fixture ipclass {index}", rows),
        )

    clash_non_ip_specials = {
        "apple_cn.txt": ["DOMAIN-SUFFIX,apple.com", "DOMAIN,apple-cn.example"],
        "lan.txt": ["DOMAIN-SUFFIX,lan", "IP-CIDR,10.0.0.0/8,no-resolve"],
        "domestic.txt": ["DOMAIN-SUFFIX,cn", "IP-CIDR,110.242.68.0/22,no-resolve"],
        "direct.txt": ["DOMAIN,unifi", "PROCESS-NAME,curl"],
        "variety.txt": [
            "DOMAIN,example.com",
            "DOMAIN-SUFFIX,example.net",
            "DOMAIN-KEYWORD,adserver",
            "DOMAIN-WILDCARD,*.ads.example",
            "IP-CIDR,10.0.0.0/8,no-resolve",
            "IP-CIDR6,2001:db8::/32,no-resolve",
            "IP-ASN,13335",
            "PROCESS-NAME,curl",
            "DST-PORT,443",
            "SRC-PORT,8080",
            "GEOIP,CN,no-resolve",
            "AND,((DOMAIN,example.com),(PROCESS-NAME,curl))",
            "OR,((DOMAIN,a.example),(DOMAIN,b.example))",
            "NOT,((DOMAIN,blocked.example))",
        ],
    }
    for name, rows in clash_non_ip_specials.items():
        write(f"Clash/non_ip/{name}", rule_file_bytes(f"Fixture {name}", rows))
    for index in range(31):
        write(
            f"Clash/non_ip/nonip_{index:02d}.txt",
            rule_file_bytes(f"Fixture non_ip {index}", [f"DOMAIN,nonip-{index:02d}.example"]),
        )

    for name in LIST_DOMSET_NAMES:
        if name == "speedtest":
            rows = [WATERMARK, WATERMARK, ".fast.com"]
        else:
            rows = [f".{name}.example", f"{name}.example.org"]
        write(
            f"List/domainset/{name}.conf",
            rule_file_bytes(f"Fixture list {name}", rows),
        )

    write(
        "List/non_ip/direct.conf",
        rule_file_bytes(
            "Fixture direct",
            ["DOMAIN,unifi", "PROCESS-NAME,curl", "DOMAIN-SUFFIX,lan"],
            size=7,
            trailing_comments=("#", "#", "#", "#"),
        ),
    )
    list_non_ip_specials = {
        "apple_cn.conf": ["DOMAIN,apple-cn.example", "USER-AGENT,AppleTV*"],
        "lan.conf": ["DOMAIN-SUFFIX,lan", "IP-CIDR,10.0.0.0/8,no-resolve"],
        "domestic.conf": ["DOMAIN-SUFFIX,cn", "IP-CIDR,110.242.68.0/22,no-resolve"],
        "variety.conf": [
            "DOMAIN,example.com",
            "DOMAIN-SUFFIX,example.net",
            "DOMAIN-KEYWORD,adserver",
            "DOMAIN-WILDCARD,*.ads.example",
            "IP-CIDR,10.0.0.0/8,no-resolve",
            "IP-CIDR6,2001:db8::/32,no-resolve",
            "IP-ASN,13335",
            "USER-AGENT,AppleTV*",
            "PROCESS-NAME,curl",
            r"URL-REGEX,^https://example\.com/",
            "DEST-PORT,7680",
            "AND,((DOMAIN,api.onedrive.com),(PROCESS-NAME,*CloudMounter))",
            "OR,((DOMAIN,a.example),(DOMAIN,b.example))",
            "NOT,((DOMAIN,blocked.example))",
        ],
    }
    for name, rows in list_non_ip_specials.items():
        write(f"List/non_ip/{name}", rule_file_bytes(f"Fixture list {name}", rows))
    for index in range(32):
        write(
            f"List/non_ip/listnonip_{index:02d}.conf",
            rule_file_bytes(f"Fixture list non_ip {index}", [f"DOMAIN,listnonip-{index:02d}.example"]),
        )

    write(
        "List/ip/china_ip.conf",
        rule_file_bytes(
            "Mainland China IPv4 CIDR",
            [f"DOMAIN,{WATERMARK}", "IP-CIDR,1.1.8.0/24"],
            license_line="# License: CC BY-SA 2.0",
        ),
    )
    write(
        "List/ip/china_ip_ipv6.conf",
        rule_file_bytes(
            "Mainland China IPv6 CIDR",
            [f"DOMAIN,{WATERMARK}", "IP-CIDR6,2001:250::/30"],
            license_line="# License: CC BY-SA 2.0",
        ),
    )
    write(
        "List/ip/domestic.conf",
        rule_file_bytes("Fixture domestic ip", ["IP-CIDR,140.205.1.0/24,no-resolve"]),
    )
    write(
        "List/ip/lan.conf",
        rule_file_bytes("Fixture lan ip", ["IP-CIDR,10.0.0.0/8"]),
    )
    for index in range(17):
        write(
            f"List/ip/listip_{index:02d}.conf",
            rule_file_bytes(f"Fixture list ip {index}", ["IP-CIDR,192.0.2.0/24,no-resolve"]),
        )

    for relative_path in SKIPPED_DEPRECATED:
        write(relative_path, DEPRECATED_BYTES)

    return fixture


class BuildTestCase(unittest.TestCase):
    def setUp(self):
        self.case_dir = Path(tempfile.mkdtemp(dir=TEST_RUN_DIR))
        self.addCleanup(shutil.rmtree, self.case_dir, ignore_errors=True)

    def make_compact_fixture(self, name: str = "fixture") -> Path:
        return create_compact_fixture(self.case_dir / name)

    def init_git_repo(self, fixture: Path, message: str = "init") -> str:
        subprocess.run(["git", "init", "-q", str(fixture)], check=True)
        subprocess.run(
            ["git", "-C", str(fixture), "config", "user.name", "Test User"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(fixture), "config", "user.email", "test@example.com"],
            check=True,
        )
        return self.git_commit(fixture, message)

    def git_commit(self, repo: Path, message: str = "update") -> str:
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "commit", "-q", "--no-gpg-sign", "-m", message],
            check=True,
        )
        return subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
        ).strip()

    def build(
        self,
        fixture: Path,
        name: str = "dist",
        *,
        upstream_commit: str | None = TEST_COMMIT,
    ) -> tuple[Path, dict]:
        out = self.case_dir / name
        manifest = build_rules.build_rules(
            source_dir=fixture,
            mihomo=MIHOMO,
            out_dir=out,
            upstream_commit=upstream_commit,
        )
        return out, manifest

    def assert_rejected(
        self,
        fixture: Path,
        pattern: str | None = None,
        *,
        upstream_commit: str | None = TEST_COMMIT,
    ) -> None:
        out = self.case_dir / "out"
        with self.assertRaises(build_rules.ValidationError) as ctx:
            build_rules.build_rules(
                source_dir=fixture,
                mihomo=MIHOMO,
                out_dir=out,
                upstream_commit=upstream_commit,
            )
        if pattern is not None:
            self.assertRegex(str(ctx.exception), pattern)
        self.assertFalse(out.exists())


class EmptyTextTests(unittest.TestCase):
    def test_known_empty_text_and_recovery(self):
        for path in sorted(build_rules.KNOWN_EMPTY_TEXT):
            with self.subTest(path=path):
                for rows in ([], ["DOMAIN,example.com"]):
                    raw = rule_file_bytes("Regional", rows)
                    parsed = build_rules.parse_and_validate_file(raw, upstream_path=path)
                    self.assertFalse(parsed.deprecated)
                    self.assertEqual(parsed.rule_count, len(rows))
                    self.assertNotEqual(parsed.spec.format, "mrs")

    def test_reject_damaged_or_unexpected_empty(self):
        path = "Clash/ip/stream_eu.txt"
        empty = rule_file_bytes("Regional", [])
        for name, data in (
            (path, b""),
            (path, empty[:-10]),
            (path, rule_file_bytes("Regional", [], size=1)),
            (path, rule_file_bytes("Regional", ["DOMAIN,example.com"], size=0)),
            (path, rule_file_bytes("Regional", [], trailing_comments=("# hidden",))),
            ("Clash/ip/ai.txt", empty),
            ("List/non_ip/cloudmounter.conf", empty),
            ("Clash/domainset/cdn.txt", empty),
        ):
            with self.subTest(name=name, data=data), self.assertRaises(build_rules.ValidationError):
                build_rules.parse_and_validate_file(data, upstream_path=name)

    def test_empty_manifest_must_match_payload(self):
        spec = build_rules.spec_for_upstream_path("List/ip/stream_eu.conf")
        raw = rule_file_bytes("Regional", [])
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / spec.output_path
            target.parent.mkdir(parents=True)
            target.write_bytes(raw)
            meta = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), rule_count=1)
            with self.assertRaisesRegex(build_rules.ValidationError, "inconsistent rule count"):
                build_rules._verify_file_contents(Path(root), spec.output_path, spec, meta)


class FullBuildTests(BuildTestCase):
    def test_full_build_verify_and_preservation(self):
        upstream = UPSTREAM_DIR
        self.assertTrue(upstream.is_dir(), f"UPSTREAM_DIR not found: {upstream}")
        expected_commit = (
            subprocess.check_output(
                ["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True
            ).strip()
            if (upstream / ".git").exists()
            else TEST_COMMIT
        )
        dist, manifest = self.build(
            upstream, "dist-full", upstream_commit=expected_commit
        )
        verified = build_rules.verify_dir(dist, source_dir=upstream)
        self.assertEqual(verified, manifest)
        verified_with_upstream = build_rules.verify_dir(
            dist,
            source_dir=upstream,
            upstream_commit=expected_commit,
            mihomo=MIHOMO,
        )
        self.assertEqual(verified_with_upstream, manifest)

        expected_map = expected_upstream_mapping(upstream)
        counts = Counter(item[2] for item in expected_map.values())
        self.assertEqual(manifest["counts"], {
            "mihomo_mrs": counts["mrs"], "mihomo_txt": counts["text"],
            "sr_conf": counts["conf"], "total": len(expected_map),
        })
        self.assertTrue(all(counts[k] > 0 for k in ("mrs","text","conf")))
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["upstream_repo"], "https://github.com/SukkaLab/ruleset.skk.moe")
        self.assertEqual(manifest["upstream_commit"], expected_commit)
        self.assertEqual(
            manifest["builder_sha256"],
            hashlib.sha256((REPO_ROOT / "build_rules.py").read_bytes()).hexdigest(),
        )
        self.assertEqual(manifest["mihomo_version"], mihomo_version())
        deprecated = sorted(p.relative_to(upstream).as_posix()
                            for side, ext in (("Clash","txt"),("List","conf"))
                            for layer in ("domainset","non_ip","ip")
                            for p in (upstream/side/layer).glob("*."+ext) if is_deprecated_source(p))
        self.assertEqual(manifest["skipped_deprecated"], deprecated)
        self.assertEqual(set(manifest["sha256"]), set(expected_map))
        self.assertEqual(set(manifest["files"]), set(expected_map))

        expected_files = set(expected_map) | {"manifest.json", "index.html", ".nojekyll"}
        files_on_disk = {
            path.relative_to(dist).as_posix() for path in dist.rglob("*") if path.is_file()
        }
        self.assertEqual(files_on_disk, expected_files)
        self.assertEqual((dist / ".nojekyll").read_bytes(), b"")

        license_counter: Counter[str] = Counter()
        mrs_count = 0
        for rel, (source_rel, behavior, file_format) in sorted(expected_map.items()):
            source_path = upstream / source_rel
            source_bytes = source_path.read_bytes()
            data = (dist / rel).read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            meta = manifest["files"][rel]
            self.assertEqual(
                set(meta),
                {"bytes", "rule_count", "license", "upstream_path", "behavior", "format", "sha256"},
                rel,
            )
            self.assertEqual(manifest["sha256"][rel], digest, rel)
            self.assertEqual(meta["bytes"], len(data), rel)
            self.assertEqual(meta["sha256"], digest, rel)
            self.assertEqual(meta["upstream_path"], source_rel, rel)
            self.assertEqual(meta["behavior"], behavior, rel)
            self.assertEqual(meta["format"], file_format, rel)
            expected_license = source_license_id(source_path)
            self.assertEqual(meta["license"], expected_license, rel)
            license_counter[expected_license] += 1
            self.assertEqual(meta["rule_count"], count_rules(source_path), rel)
            if rel.endswith(".mrs"):
                mrs_count += 1
                self.assertTrue(data.startswith(ZSTD_MAGIC), rel)
                self.assertEqual(meta["format"], "mrs", rel)
                self.assertNotEqual(data, source_bytes, rel)
            else:
                self.assertEqual(data, source_bytes, rel)
                text = data.decode("utf-8")
                lines = text.splitlines()
                self.assertIn("# Sukka's Ruleset - ", "\n".join(lines[:4]), rel)
                self.assertIn("# License: ", "\n".join(lines[:10]), rel)
                self.assertIn("# Homepage: https://ruleset.skk.moe", text, rel)
                self.assertIn("# GitHub: https://github.com/SukkaW/Surge", text, rel)
                self.assertRegex(lines[-1], r"^#+ EOF #+$")
                self.assertEqual(meta["format"], "text" if rel.startswith("mihomo/") else "conf", rel)

        self.assertEqual(mrs_count, counts["mrs"])
        self.assertEqual(license_counter["AGPL-3.0"], len(expected_map) - 4)
        self.assertEqual(license_counter["CC BY-SA 2.0"], 4)
        for rel in (
            "mihomo/ip/china_ip.mrs",
            "mihomo/ip/china_ip_ipv6.mrs",
            "sr/ip/china_ip.conf",
            "sr/ip/china_ip_ipv6.conf",
        ):
            self.assertEqual(manifest["files"][rel]["license"], "CC BY-SA 2.0", rel)

        direct_meta = manifest["files"]["sr/non_ip/direct.conf"]
        self.assertEqual(direct_meta["rule_count"], count_rules(upstream / "List/non_ip/direct.conf"))
        direct_text = (upstream / "List/non_ip/direct.conf").read_text(encoding="utf-8")
        self.assertRegex(direct_text, r"(?m)^# Size: \d+$")
        self.assertEqual(direct_meta["bytes"], (dist / "sr/non_ip/direct.conf").stat().st_size)

        speedtest_meta = manifest["files"]["mihomo/domainset/speedtest.mrs"]
        self.assertEqual(speedtest_meta["rule_count"], count_rules(upstream / "Clash/domainset/speedtest.txt"))
        speedtest_text = (upstream / "Clash/domainset/speedtest.txt").read_text(encoding="utf-8")
        self.assertGreaterEqual(speedtest_text.splitlines().count(WATERMARK), 1)

        index_text = (dist / "index.html").read_text(encoding="utf-8")
        self.assertIn("<!DOCTYPE html>", index_text)
        self.assertIn("<title>sukka-ruleset-mrs</title>", index_text)
        for anchor in ("mrs", "txt", "conf"):
            self.assertIn(f'href="#{anchor}"', index_text)
            self.assertEqual(index_text.count(f'id="{anchor}"'), 1)
            self.assertIn(f'tabindex="0" aria-labelledby="{anchor}"', index_text)
        for needle in (
            "https://skk.moe",
            "https://github.com/SukkaW/Surge",
            "https://github.com/SukkaLab/ruleset.skk.moe",
            "https://github.com/Zhzy223/sukka-ruleset-mrs",
            "AGPL-3.0",
            "CC BY-SA 2.0",
            expected_commit,
            manifest["mihomo_version"],
            "mihomo .mrs",
            "mihomo .txt",
            "Shadowrocket / Surge .conf",
            f"mihomo .mrs: <strong>{counts['mrs']}</strong>",
            f"mihomo .txt: <strong>{counts['text']}</strong>",
            f"Shadowrocket / Surge .conf: <strong>{counts['conf']}</strong>",
            f"Total published rule files: <strong>{len(expected_map)}</strong>",
        ):
            self.assertIn(needle, index_text)
        for rel in expected_map:
            self.assertIn(f'href="{rel}"', index_text)
        self.assertIn('href="manifest.json"', index_text)
        self.assertNotIn("<script", index_text.lower())
        self.assertNotIn('rel="stylesheet"', index_text.lower())
        for rel in deprecated:
            self.assertNotIn(rel, index_text)


class CompactFixtureTests(BuildTestCase):
    def test_compact_build_accepts_quirks_and_metadata(self):
        fixture = self.make_compact_fixture()
        out, manifest = self.build(fixture)
        build_rules.verify_dir(out)
        self.assertEqual(
            manifest["counts"],
            {"mihomo_mrs": 12, "mihomo_txt": 56, "sr_conf": 67, "total": 135},
        )
        self.assertEqual(manifest["skipped_deprecated"], SKIPPED_DEPRECATED)

        direct_source = fixture / "List/non_ip/direct.conf"
        direct_lines = direct_source.read_text(encoding="utf-8").splitlines()
        self.assertEqual(direct_lines[-5:-1], ["#", "#", "#", "#"])
        self.assertIn("# Size: 7", direct_lines[:10])
        direct_meta = manifest["files"]["sr/non_ip/direct.conf"]
        self.assertEqual(direct_meta["rule_count"], 3)
        self.assertEqual(direct_meta["bytes"], direct_source.stat().st_size)

        speedtest_source = fixture / "Clash/domainset/speedtest.txt"
        speedtest_lines = speedtest_source.read_text(encoding="utf-8").splitlines()
        self.assertEqual(speedtest_lines.count(WATERMARK), 2)
        speedtest_meta = manifest["files"]["mihomo/domainset/speedtest.mrs"]
        self.assertEqual(speedtest_meta["rule_count"], 4)
        self.assertTrue((out / "mihomo/domainset/speedtest.mrs").read_bytes().startswith(ZSTD_MAGIC))

        list_speedtest_lines = (fixture / "List/domainset/speedtest.conf").read_text(
            encoding="utf-8"
        ).splitlines()
        self.assertEqual(list_speedtest_lines.count(WATERMARK), 2)
        self.assertEqual(manifest["files"]["sr/domainset/speedtest.conf"]["rule_count"], 3)

        self.assertEqual(
            manifest["files"]["mihomo/ip/china_ip.mrs"]["license"], "CC BY-SA 2.0"
        )
        self.assertEqual(
            manifest["files"]["sr/ip/china_ip_ipv6.conf"]["license"], "CC BY-SA 2.0"
        )
        self.assertEqual(
            manifest["files"]["mihomo/non_ip/lan.txt"]["license"], "AGPL-3.0"
        )
        licenses = Counter(meta["license"] for meta in manifest["files"].values())
        self.assertEqual(licenses["CC BY-SA 2.0"], 4)
        self.assertEqual(licenses["AGPL-3.0"], 131)


class VerifyDirectoryTests(BuildTestCase):
    def test_manifest_provenance(self):
        dist = self.built_dist()
        path = dist / "manifest.json"
        original = path.read_text()
        for key, value in (("upstream_repo", ""), ("builder_sha256", "0"*64),
                           ("upstream_commit", "bad"), ("mihomo_version", None)):
            for missing in (False, True):
                with self.subTest(key=key, missing=missing):
                    data = json.loads(original)
                    if missing:
                        del data[key]
                    else:
                        data[key] = value
                    path.write_text(json.dumps(data))
                    with self.assertRaises(build_rules.ValidationError):
                        build_rules.verify_dir(dist)

    def test_modified_metadata_and_index(self):
        dist = self.built_dist()
        path = dist / "manifest.json"
        original = path.read_bytes()
        for key, value in (("behavior", "bad"), ("format", "bad"),
                           ("upstream_path", "bad"), ("rule_count", -1)):
            with self.subTest(key=key):
                data = json.loads(original)
                next(iter(data["files"].values()))[key] = value
                path.write_text(json.dumps(data))
                with self.assertRaises(build_rules.ValidationError):
                    build_rules.verify_dir(dist)
        path.write_bytes(original)
        (dist / "index.html").write_text("changed")
        with self.assertRaises(build_rules.ValidationError):
            build_rules.verify_dir(dist)

    def test_adjacent_cidrs(self):
        fixture = self.make_compact_fixture()
        append_rule(fixture / "Clash/ip/china_ip.txt", "1.1.9.0/24")
        self.build(fixture)

    def built_dist(self) -> Path:
        fixture = self.make_compact_fixture()
        out, _ = self.build(fixture)
        return out

    def test_verify_allows_license_and_notice(self):
        dist = self.built_dist()
        shutil.copyfile(REPO_ROOT / "LICENSE", dist / "LICENSE")
        (dist / "NOTICE").write_text("notice\n", encoding="utf-8")
        build_rules.verify_dir(dist)

    def test_verify_detects_tampered_file_bytes(self):
        base = self.built_dist()
        for index, rel in enumerate(
            ("mihomo/non_ip/lan.txt", "mihomo/domainset/speedtest.mrs", "sr/non_ip/direct.conf")
        ):
            with self.subTest(file=rel):
                dist = self.case_dir / f"tampered-{index}"
                shutil.copytree(base, dist)
                target = dist / rel
                target.write_bytes(target.read_bytes() + b"tampered\n")
                with self.assertRaisesRegex(build_rules.ValidationError, "mismatch"):
                    build_rules.verify_dir(dist)

    def test_verify_detects_missing_files(self):
        base = self.built_dist()
        for index, rel in enumerate(
            (
                "mihomo/domainset/apple_cdn.mrs",
                "mihomo/non_ip/lan.txt",
                "sr/non_ip/direct.conf",
                "manifest.json",
                "index.html",
                ".nojekyll",
            )
        ):
            with self.subTest(file=rel):
                dist = self.case_dir / f"missing-{index}"
                shutil.copytree(base, dist)
                (dist / rel).unlink()
                with self.assertRaises(build_rules.ValidationError):
                    build_rules.verify_dir(dist)

    def test_verify_detects_extra_rule_file(self):
        dist = self.built_dist()
        extra = dist / "mihomo/ip/extra.txt"
        extra.write_text("DOMAIN,example.com\n", encoding="utf-8")
        with self.assertRaisesRegex(build_rules.ValidationError, "unexpected extra files"):
            build_rules.verify_dir(dist)

    def test_verify_rejects_single_missing_file_manifest(self):
        base = self.built_dist()
        cases = (
            ("mihomo/domainset/apple_cdn.mrs", "mihomo_mrs"),
            ("mihomo/non_ip/lan.txt", "mihomo_txt"),
            ("sr/non_ip/direct.conf", "sr_conf"),
        )
        for index, (rel, count_key) in enumerate(cases):
            with self.subTest(file=rel):
                dist = self.case_dir / f"below-min-{index}"
                shutil.copytree(base, dist)
                (dist / rel).unlink()
                manifest = json.loads((dist / "manifest.json").read_text(encoding="utf-8"))
                del manifest["files"][rel]
                del manifest["sha256"][rel]
                manifest["counts"][count_key] -= 1
                manifest["counts"]["total"] -= 1
                (dist / "manifest.json").write_text(
                    json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                (dist / "index.html").write_text(
                    build_rules._render_index(manifest), encoding="utf-8"
                )
                with self.assertRaisesRegex(build_rules.ValidationError, "below minimum"):
                    build_rules.verify_dir(dist)


class ValidationRejectionTests(BuildTestCase):
    def test_rule_inside_header(self):
        fixture = self.make_compact_fixture("header-rule")
        path = fixture / "Clash/non_ip/lan.txt"
        lines = path.read_text().splitlines(keepends=True)
        lines.insert(1, "DOMAIN,example.org\n")
        path.write_text("".join(lines))
        self.assert_rejected(fixture, "non-comment in header")

    def test_cidr_family(self):
        for value, family in (("192.0.2.0/24", 4), ("2001:db8::/32", 6)):
            with self.subTest(value=value):
                build_rules.validate_cidr(value, version=family, label="test")
                with self.assertRaisesRegex(build_rules.ValidationError, "expected IPv"):
                    build_rules.validate_cidr(value, version=10-family, label="test")

    def test_invalid_combinations_and_ports(self):
        spec = build_rules.spec_for_upstream_path("List/non_ip/lan.conf")
        for row in ("AND,((DOMAIN,a.com)", "NOT,((UNKNOWN,a))",
                    "OR,((DOMAIN,a.com),(DEST-PORT,65536))", "DEST-PORT,80-20"):
            with self.subTest(row=row), self.assertRaises(build_rules.ValidationError):
                build_rules.validate_rows(spec, [row])

    def test_rejects_missing_title(self):
        fixture = self.make_compact_fixture()
        replace_title(fixture / "Clash/non_ip/apple_cn.txt")
        self.assert_rejected(fixture, r"missing title line")

    def test_rejects_bad_size_header(self):
        cases = (
            ("1", r"# Size 1 is smaller than rule count 2"),
            ("3", r"# Size 3 exceeds body line count 2"),
            ("abc", r"expected exactly one valid # Size header"),
        )
        for index, (size_value, pattern) in enumerate(cases):
            with self.subTest(size=size_value):
                fixture = self.make_compact_fixture(f"fixture-size-{index}")
                replace_size(fixture / "Clash/non_ip/lan.txt", size_value)
                self.assert_rejected(fixture, pattern)

    def test_rejects_missing_eof(self):
        fixture = self.make_compact_fixture()
        remove_last_line(fixture / "Clash/non_ip/lan.txt")
        self.assert_rejected(fixture, r"EOF")

    def test_rejects_zero_rule_rows(self):
        fixture = self.make_compact_fixture()
        path = fixture / "Clash/non_ip/lan.txt"
        path.write_bytes(rule_file_bytes("Fixture empty", []))
        self.assert_rejected(fixture, r"no rule rows")

    def test_rejects_wrong_ip_family(self):
        cases = (
            ("Clash/ip/china_ip.txt", "1.1.8.0/24", "2001:db8::/32", None, r"expected IPv4"),
            ("Clash/ip/china_ip_ipv6.txt", "2001:250::/30", "10.0.0.0/8", None, r"expected IPv6"),
            (
                "Clash/ip/domestic.txt",
                "IP-CIDR,140.205.1.0/24,no-resolve",
                "IP-CIDR,2001:db8::/32,no-resolve",
                None,
                r"expected IPv4",
            ),
            ("Clash/non_ip/lan.txt", None, "IP-CIDR6,10.0.0.0/8", "append", r"expected IPv6"),
        )
        for index, (rel, old_line, new_line, action, pattern) in enumerate(cases):
            with self.subTest(rel=rel, new_line=new_line):
                fixture = self.make_compact_fixture(f"fixture-ip-{index}")
                if action == "append":
                    append_rule(fixture / rel, new_line)
                else:
                    replace_line(fixture / rel, old_line, new_line)
                self.assert_rejected(fixture, pattern)

    def test_rejects_zero_prefix_length(self):
        cases = (
            ("Clash/ip/china_ip.txt", "1.1.8.0/24", "0.0.0.0/0"),
            ("Clash/ip/china_ip_ipv6.txt", "2001:250::/30", "::/0"),
            (
                "Clash/ip/domestic.txt",
                "IP-CIDR,140.205.1.0/24,no-resolve",
                "IP-CIDR,0.0.0.0/0,no-resolve",
            ),
        )
        for index, (rel, old_line, new_line) in enumerate(cases):
            with self.subTest(rel=rel, new_line=new_line):
                fixture = self.make_compact_fixture(f"fixture-prefix-{index}")
                replace_line(fixture / rel, old_line, new_line)
                self.assert_rejected(fixture, r"zero prefix length")

    def test_rejects_invalid_domain_over_253_chars(self):
        self.assertGreater(len(LONG_DOMAIN), 253)
        cases = (
            ("Clash/domainset/apple_cdn.txt", f"+.{LONG_DOMAIN}"),
            ("List/domainset/apple_cdn.conf", f".{LONG_DOMAIN}"),
            ("Clash/non_ip/lan.txt", f"DOMAIN,{LONG_DOMAIN}"),
        )
        for index, (rel, rule) in enumerate(cases):
            with self.subTest(rel=rel):
                fixture = self.make_compact_fixture(f"fixture-domain-{index}")
                append_rule(fixture / rel, rule)
                self.assert_rejected(fixture, r"253")

    def test_rejects_unknown_rule_types(self):
        for index, relative_path in enumerate(
            ("Clash/non_ip/lan.txt", "List/non_ip/lan.conf")
        ):
            with self.subTest(path=relative_path):
                fixture = self.make_compact_fixture(f"fixture-rule-{index}")
                append_rule(fixture / relative_path, "REJECT,example.com")
                self.assert_rejected(fixture, r"disallowed or unknown rule type")

    def test_rejects_missing_or_unknown_license(self):
        missing_fixture = self.make_compact_fixture("fixture-license-missing")
        remove_line(missing_fixture / "Clash/non_ip/apple_cn.txt", "# License: AGPL 3.0")
        self.assert_rejected(missing_fixture, r"# License")

        unknown_fixture = self.make_compact_fixture("fixture-license-unknown")
        replace_license(unknown_fixture / "Clash/non_ip/apple_cn.txt", "# License: MIT")
        self.assert_rejected(unknown_fixture, r"unknown license")

    def test_rejects_invalid_utf8(self):
        fixture = self.make_compact_fixture()
        (fixture / "Clash/non_ip/lan.txt").write_bytes(b"\xff\xfe\x00bad\n")
        self.assert_rejected(fixture, r"invalid UTF-8")

    def test_rejects_insufficient_file_counts(self):
        fixture = self.case_dir / "tiny-fixture"
        destination = fixture / "Clash/domainset/apple_cdn.txt"
        destination.parent.mkdir(parents=True)
        destination.write_bytes(rule_file_bytes("Tiny", ["+.example.com"]))
        self.assert_rejected(fixture, r"below minimum")

    def test_snapshot_after_fake_ip_filter_removal(self):
        fixture = self.make_compact_fixture("new-inventory")
        (fixture / "Clash/domainset/clash_fake_ip_filter.txt").unlink()
        dist, manifest = self.build(fixture, "new-dist")
        self.assertEqual(manifest["counts"]["mihomo_mrs"], 11)
        self.assertEqual(build_rules.verify_dir(dist), manifest)
        (fixture / "Clash/domainset/apple_cdn.txt").rename(fixture / "Clash/domainset/other.txt")
        self.assert_rejected(fixture, "missing.*apple_cdn")

    def test_rejects_single_missing_file_from_baseline(self):
        for index, rel in enumerate(
            (
                "Clash/domainset/apple_cdn.txt",
                "Clash/non_ip/lan.txt",
                "List/non_ip/direct.conf",
            )
        ):
            with self.subTest(path=rel):
                fixture = self.make_compact_fixture(f"missing-one-{index}")
                (fixture / rel).unlink()
                self.assert_rejected(fixture, r"below minimum")


class GitUpstreamIntegrityTests(BuildTestCase):
    def _rewrite_manifest_and_index(self, dist: Path, manifest: dict) -> None:
        (dist / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (dist / "index.html").write_text(
            build_rules._render_index(manifest), encoding="utf-8"
        )

    def test_rejects_same_type_equal_count_substitution(self):
        cases = (
            ("Clash/domainset/apple_cdn.txt", "Clash/domainset/evil_cdn.txt", ["+.evil.example"]),
            ("Clash/non_ip/nonip_00.txt", "Clash/non_ip/evil_00.txt", ["DOMAIN,evil.example"]),
            ("List/non_ip/listnonip_00.conf", "List/non_ip/evil_00.conf", ["DOMAIN,evil.example"]),
        )
        for index, (old_rel, new_rel, rows) in enumerate(cases):
            for staged in (False, True):
                with self.subTest(old_rel=old_rel, staged=staged):
                    repo = self.make_compact_fixture(f"sub-{index}-{staged}")
                    commit = self.init_git_repo(repo)
                    (repo / old_rel).unlink()
                    (repo / new_rel).write_bytes(rule_file_bytes("Substitute", rows))
                    if staged:
                        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
                    self.assert_rejected(
                        repo, r"missing .* file|unexpected file", upstream_commit=commit
                    )

    def test_rejects_uncommitted_content_change_swap_and_deprecate_replace(self):
        repo = self.make_compact_fixture("tamper-content")
        commit = self.init_git_repo(repo)
        append_rule(repo / "Clash/non_ip/lan.txt", "DOMAIN,injected.example")
        self.assert_rejected(repo, r"content differs", upstream_commit=commit)

        repo_swap = self.make_compact_fixture("tamper-swap")
        commit_swap = self.init_git_repo(repo_swap)
        a_path = repo_swap / "Clash/non_ip/nonip_00.txt"
        b_path = repo_swap / "Clash/non_ip/nonip_01.txt"
        a_bytes, b_bytes = a_path.read_bytes(), b_path.read_bytes()
        a_path.write_bytes(b_bytes)
        b_path.write_bytes(a_bytes)
        self.assert_rejected(repo_swap, r"content differs", upstream_commit=commit_swap)

        repo_dep = self.make_compact_fixture("tamper-dep-replace")
        commit_dep = self.init_git_repo(repo_dep)
        (repo_dep / "Clash/non_ip/nonip_00.txt").write_bytes(DEPRECATED_BYTES)
        (repo_dep / "Clash/non_ip/replacement.txt").write_bytes(
            rule_file_bytes("Replacement", ["DOMAIN,replacement.example"])
        )
        self.assert_rejected(repo_dep, r"unexpected file", upstream_commit=commit_dep)

    def test_rejects_symlink_and_fake_git_and_wrong_commit(self):
        repo = self.make_compact_fixture("symlink-git")
        commit = self.init_git_repo(repo)
        target = repo / "Clash/non_ip/nonip_00.txt"
        target.unlink()
        target.symlink_to(repo / "Clash/non_ip/nonip_01.txt")
        self.assert_rejected(repo, r"symlink", upstream_commit=commit)

        fake_git = self.make_compact_fixture("fake-git")
        (fake_git / ".git").mkdir()
        (fake_git / "Clash/domainset/apple_cdn.txt").unlink()
        self.assert_rejected(fake_git, r"git", upstream_commit=TEST_COMMIT)

        repo_commits = self.make_compact_fixture("two-commits")
        commit1 = self.init_git_repo(repo_commits, "c1")
        append_rule(repo_commits / "Clash/non_ip/lan.txt", "DOMAIN,added-in-c2.example")
        commit2 = self.git_commit(repo_commits, "c2")
        self.assertNotEqual(commit1, commit2)
        self.assert_rejected(repo_commits, r"content differs", upstream_commit=commit1)
        self.assert_rejected(
            repo_commits,
            r"git command failed",
            upstream_commit="f" * 40,
        )
        self.assert_rejected(repo_commits, r"invalid upstream_commit", upstream_commit="bad")

    def test_source_loader_honors_real_commit_add_delete_deprecate(self):
        repo = self.make_compact_fixture("real-commits-loader")
        self.init_git_repo(repo, "base")

        (repo / "Clash/non_ip/new_added.txt").write_bytes(
            rule_file_bytes("New", ["DOMAIN,new-added.example"])
        )
        c_add = self.git_commit(repo, "add")
        is_git, _, _, _, _, active_add = build_rules._load_and_validate_source(
            repo, upstream_commit=c_add
        )
        self.assertTrue(is_git)
        self.assertEqual(len(active_add), 136)

        (repo / "Clash/non_ip/new_added.txt").unlink()
        (repo / "Clash/domainset/apple_cdn.txt").unlink()
        (repo / "Clash/non_ip/nonip_00.txt").unlink()
        (repo / "List/ip/listip_00.conf").unlink()
        c_del = self.git_commit(repo, "delete below static minimums")
        _, _, _, _, _, active_del = build_rules._load_and_validate_source(
            repo, upstream_commit=c_del
        )
        self.assertEqual(len(active_del), 132)

        (repo / "Clash/domainset/cdn.txt").write_bytes(DEPRECATED_BYTES)
        c_dep = self.git_commit(repo, "deprecate below static minimums")
        _, _, _, _, skipped_dep, active_dep = build_rules._load_and_validate_source(
            repo, upstream_commit=c_dep
        )
        self.assertIn("Clash/domainset/cdn.txt", skipped_dep)
        self.assertEqual(len(active_dep), 131)

    def test_git_real_commit_add_delete_deprecate_end_to_end(self):
        repo = self.make_compact_fixture("git-e2e")
        c1 = self.init_git_repo(repo, "baseline")
        out1, m1 = self.build(repo, "dist-c1", upstream_commit=c1)
        self.assertEqual(
            build_rules.verify_dir(out1, source_dir=repo, upstream_commit=c1, mihomo=MIHOMO),
            m1,
        )

        (repo / "Clash/domainset/extra_dom.txt").write_bytes(
            rule_file_bytes("Extra dom", ["+.extra-dom.example"])
        )
        c2 = self.git_commit(repo, "add domainset")
        out2, m2 = self.build(repo, "dist-c2", upstream_commit=c2)
        self.assertEqual(m2["counts"]["mihomo_mrs"], 13)
        self.assertEqual(
            build_rules.verify_dir(out2, source_dir=repo, upstream_commit=c2, mihomo=MIHOMO),
            m2,
        )

        (repo / "Clash/domainset/extra_dom.txt").unlink()
        (repo / "Clash/domainset/apple_cdn.txt").unlink()
        (repo / "Clash/non_ip/nonip_00.txt").unlink()
        (repo / "List/ip/listip_00.conf").unlink()
        c3 = self.git_commit(repo, "delete below baseline")
        out3, m3 = self.build(repo, "dist-c3", upstream_commit=c3)
        self.assertEqual(
            m3["counts"],
            {"mihomo_mrs": 11, "mihomo_txt": 55, "sr_conf": 66, "total": 132},
        )
        self.assertEqual(
            build_rules.verify_dir(out3, source_dir=repo, upstream_commit=c3, mihomo=MIHOMO),
            m3,
        )

        (repo / "Clash/domainset/cdn.txt").write_bytes(DEPRECATED_BYTES)
        c4 = self.git_commit(repo, "deprecate below baseline")
        out4, m4 = self.build(repo, "dist-c4", upstream_commit=c4)
        self.assertEqual(m4["counts"]["mihomo_mrs"], 10)
        self.assertIn("Clash/domainset/cdn.txt", m4["skipped_deprecated"])
        self.assertEqual(
            build_rules.verify_dir(out4, source_dir=repo, upstream_commit=c4, mihomo=MIHOMO),
            m4,
        )

    def test_verify_dir_with_source_detects_tampered_dist_and_manifest(self):
        repo = self.make_compact_fixture("verify-upstream")
        c1 = self.init_git_repo(repo, "c1")
        base_dist, manifest = self.build(repo, "dist-base", upstream_commit=c1)

        cli_ok = build_rules.main(
            [
                "verify",
                "--out-dir",
                str(base_dist),
                "--source-dir",
                str(repo),
                "--upstream-commit",
                c1,
                "--mihomo",
                MIHOMO,
            ]
        )
        self.assertEqual(cli_ok, 0)

        dist_sub = self.case_dir / "dist-sub"
        shutil.copytree(base_dist, dist_sub)
        old_key = "mihomo/non_ip/nonip_00.txt"
        new_key = "mihomo/non_ip/evil_00.txt"
        (dist_sub / new_key).write_bytes((dist_sub / old_key).read_bytes())
        (dist_sub / old_key).unlink()
        m_sub = json.loads((dist_sub / "manifest.json").read_text(encoding="utf-8"))
        m_sub["files"][new_key] = dict(m_sub["files"].pop(old_key))
        m_sub["files"][new_key]["upstream_path"] = "Clash/non_ip/evil_00.txt"
        m_sub["sha256"][new_key] = m_sub["sha256"].pop(old_key)
        self._rewrite_manifest_and_index(dist_sub, m_sub)
        build_rules.verify_dir(dist_sub)
        with self.assertRaisesRegex(build_rules.ValidationError, r"missing|unexpected"):
            build_rules.verify_dir(dist_sub, source_dir=repo, mihomo=MIHOMO)

        dist_txt = self.case_dir / "dist-txt"
        shutil.copytree(base_dist, dist_txt)
        txt_path = dist_txt / "mihomo/non_ip/lan.txt"
        new_bytes = txt_path.read_bytes() + b"DOMAIN,tampered.example\n"
        txt_path.write_bytes(new_bytes)
        new_sha = hashlib.sha256(new_bytes).hexdigest()
        m_txt = json.loads((dist_txt / "manifest.json").read_text(encoding="utf-8"))
        m_txt["files"]["mihomo/non_ip/lan.txt"]["bytes"] = len(new_bytes)
        m_txt["files"]["mihomo/non_ip/lan.txt"]["sha256"] = new_sha
        m_txt["sha256"]["mihomo/non_ip/lan.txt"] = new_sha
        self._rewrite_manifest_and_index(dist_txt, m_txt)
        build_rules.verify_dir(dist_txt)
        with self.assertRaisesRegex(build_rules.ValidationError, r"content differs"):
            build_rules.verify_dir(dist_txt, source_dir=repo, mihomo=MIHOMO)

        dist_mrs = self.case_dir / "dist-mrs"
        shutil.copytree(base_dist, dist_mrs)
        apple_bytes = (dist_mrs / "mihomo/domainset/apple_cdn.mrs").read_bytes()
        (dist_mrs / "mihomo/domainset/cdn.mrs").write_bytes(apple_bytes)
        apple_sha = hashlib.sha256(apple_bytes).hexdigest()
        m_mrs = json.loads((dist_mrs / "manifest.json").read_text(encoding="utf-8"))
        m_mrs["files"]["mihomo/domainset/cdn.mrs"]["bytes"] = len(apple_bytes)
        m_mrs["files"]["mihomo/domainset/cdn.mrs"]["sha256"] = apple_sha
        m_mrs["sha256"]["mihomo/domainset/cdn.mrs"] = apple_sha
        self._rewrite_manifest_and_index(dist_mrs, m_mrs)
        build_rules.verify_dir(dist_mrs)
        with self.assertRaisesRegex(build_rules.ValidationError, r"round-trip mismatch"):
            build_rules.verify_dir(dist_mrs, source_dir=repo, mihomo=MIHOMO)

        dist_meta = self.case_dir / "dist-meta"
        shutil.copytree(base_dist, dist_meta)
        m_meta = json.loads((dist_meta / "manifest.json").read_text(encoding="utf-8"))
        m_meta["skipped_deprecated"].append("Clash/non_ip/extra_fake.txt")
        m_meta["skipped_deprecated"].sort()
        self._rewrite_manifest_and_index(dist_meta, m_meta)
        build_rules.verify_dir(dist_meta)
        with self.assertRaisesRegex(build_rules.ValidationError, r"skipped_deprecated"):
            build_rules.verify_dir(dist_meta, source_dir=repo)

        append_rule(repo / "Clash/non_ip/lan.txt", "DOMAIN,dirty.example")
        with self.assertRaisesRegex(build_rules.ValidationError, r"content differs"):
            build_rules.verify_dir(base_dist, source_dir=repo)
        self.assertEqual(
            build_rules.main(["verify", "--out-dir", str(base_dist), "--source-dir", str(repo)]),
            1,
        )


if __name__ == "__main__":
    unittest.main()
