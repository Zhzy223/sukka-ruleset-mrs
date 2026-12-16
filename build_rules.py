import argparse
import hashlib
import html
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import uuid
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


UPSTREAM_REPO = "https://github.com/SukkaLab/ruleset.skk.moe"
HTTP_BASE = "https://ruleset.skk.moe"
HTTP_MAX_BYTES = 2 * 1024 * 1024
USER_AGENT = "sukka-ruleset-mrs/1.0 (+https://github.com/Zhzy223/sukka-ruleset-mrs)"
MOBILE_MIN_BYTES = 20_000
MOBILE_MAX_BYTES = 50_000

DOMAIN_LABEL_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
WILDCARD_LABEL_RE = re.compile(r"[A-Za-z0-9?*-]+")
SIZE_LINE_RE = re.compile(r"# Size: (\d+)")
EOF_LINE_RE = re.compile(r"#+ EOF #+")


class ValidationError(ValueError):
    pass


@dataclass(frozen=True)
class RuleSetSpec:
    item: str
    title: str
    license_id: str
    mihomo_output: str
    mihomo_kind: str
    sr_output: str | None = None


RULE_SETS = (
    RuleSetSpec(
        "domainset/apple_cdn",
        "Apple CDN",
        "AGPL-3.0",
        "mihomo/domainset/apple_cdn.mrs",
        "domain",
        "sr/domainset/apple_cdn.conf",
    ),
    RuleSetSpec(
        "non_ip/lan",
        "LAN",
        "AGPL-3.0",
        "mihomo/non_ip/lan.txt",
        "classical",
        "sr/non_ip/lan.conf",
    ),
    RuleSetSpec(
        "non_ip/apple_cn",
        "Apple China Special Domains",
        "AGPL-3.0",
        "mihomo/non_ip/apple_cn.txt",
        "classical",
        "sr/non_ip/apple_cn.conf",
    ),
    RuleSetSpec(
        "non_ip/domestic",
        "Domestic Domains",
        "AGPL-3.0",
        "mihomo/non_ip/domestic.txt",
        "classical",
        "sr/non_ip/domestic.conf",
    ),
    RuleSetSpec(
        "ip/lan",
        "LAN",
        "AGPL-3.0",
        "mihomo/ip/lan.txt",
        "classical",
    ),
    RuleSetSpec(
        "ip/domestic",
        "Mainland China Supplement CIDR",
        "AGPL-3.0",
        "mihomo/ip/domestic.txt",
        "classical",
    ),
    RuleSetSpec(
        "ip/china_ip",
        "Mainland China IPv4 CIDR",
        "CC BY-SA 2.0",
        "mihomo/ip/china_ip.mrs",
        "ipcidr",
    ),
    RuleSetSpec(
        "ip/china_ip_ipv6",
        "Mainland China IPv6 CIDR",
        "CC BY-SA 2.0",
        "mihomo/ip/china_ip_ipv6.mrs",
        "ipcidr",
    ),
)

TARGET_PATHS = tuple(
    path
    for spec in RULE_SETS
    for path in ((spec.mihomo_output, spec.sr_output) if spec.sr_output else (spec.mihomo_output,))
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_domain(value: str, *, label: str, allow_wildcard: bool = False) -> None:
    if not value:
        raise ValidationError(f"{label}: empty domain")
    if len(value) > 253:
        raise ValidationError(f"{label}: domain exceeds 253 characters ({len(value)}): {value[:64]}...")
    pattern = WILDCARD_LABEL_RE if allow_wildcard else DOMAIN_LABEL_RE
    for part in value.split("."):
        if not part or len(part) > 63 or not pattern.fullmatch(part):
            raise ValidationError(f"{label}: invalid domain {value!r}")


def _validate_cidr(value: str, *, version: int, label: str) -> None:
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValidationError(f"{label}: invalid CIDR {value!r}: {exc}") from exc
    if network.version != version:
        raise ValidationError(
            f"{label}: expected IPv{version} CIDR, got IPv{network.version}: {value!r}"
        )
    if network.prefixlen == 0:
        raise ValidationError(f"{label}: zero prefix length is not allowed: {value!r}")


def _validate_row(spec: RuleSetSpec, side: str, row: str, upstream_path: str) -> None:
    label = f"{upstream_path}: {row!r}"
    if spec.item == "domainset/apple_cdn":
        if side == "list":
            core = row[1:] if row.startswith(".") else row
        else:
            core = row[2:] if row.startswith("+.") else row
        _validate_domain(core, label=label)
        return
    if spec.item in ("ip/china_ip", "ip/china_ip_ipv6"):
        version = 4 if spec.item == "ip/china_ip" else 6
        _validate_cidr(row, version=version, label=label)
        return
    parts = row.split(",")
    rule_type = parts[0]
    is_ip = spec.item.startswith("ip/")
    if rule_type in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"):
        if is_ip and rule_type != "DOMAIN":
            raise ValidationError(f"{label}: {rule_type} is not allowed in ip/* rule sets")
        if len(parts) != 2 or not parts[1]:
            raise ValidationError(f"{label}: malformed {rule_type} rule")
        _validate_domain(parts[1], label=label, allow_wildcard=rule_type == "DOMAIN-WILDCARD")
        return
    if rule_type == "USER-AGENT":
        if side != "list" or is_ip:
            raise ValidationError(f"{label}: USER-AGENT is only allowed in List/*.conf")
        if len(parts) != 2 or not parts[1]:
            raise ValidationError(f"{label}: malformed USER-AGENT rule")
        return
    if rule_type in ("IP-CIDR", "IP-CIDR6"):
        if not is_ip:
            raise ValidationError(f"{label}: {rule_type} is only allowed in ip/* rule sets")
        if len(parts) not in (2, 3):
            raise ValidationError(f"{label}: malformed {rule_type} rule")
        if len(parts) == 3 and parts[2] != "no-resolve":
            raise ValidationError(f"{label}: unsupported {rule_type} flag {parts[2]!r}")
        version = 4 if rule_type == "IP-CIDR" else 6
        _validate_cidr(parts[1], version=version, label=label)
        return
    raise ValidationError(f"{label}: disallowed or unknown rule type {rule_type!r}")


def _parse_rule_file(raw: bytes, *, upstream_path: str, title: str) -> list[str]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"{upstream_path}: not valid UTF-8: {exc}") from exc
    lines = text.splitlines()
    if not lines:
        raise ValidationError(f"{upstream_path}: empty file")
    expected_title = f"# Sukka's Ruleset - {title}"
    if expected_title not in [line.strip() for line in lines[:4]]:
        raise ValidationError(f"{upstream_path}: missing title line {expected_title!r} in first 4 lines")
    size_values = [
        int(match.group(1))
        for line in lines[:8]
        if (match := SIZE_LINE_RE.fullmatch(line.strip()))
    ]
    if len(size_values) != 1:
        raise ValidationError(f"{upstream_path}: expected exactly one # Size: line in first 8 lines")
    if not EOF_LINE_RE.fullmatch(lines[-1]):
        raise ValidationError(f"{upstream_path}: last line is not an EOF marker")
    rules = [line for line in lines if line and not line.startswith("#")]
    if not rules:
        raise ValidationError(f"{upstream_path}: no rules")
    if len(set(rules)) != len(rules):
        duplicates = sorted(rule for rule, count in Counter(rules).items() if count > 1)
        raise ValidationError(f"{upstream_path}: duplicate rule rows: {duplicates[:5]}")
    if size_values[0] != len(rules):
        raise ValidationError(
            f"{upstream_path}: # Size {size_values[0]} does not match rule count {len(rules)}"
        )
    return rules


def _format_counter_diff(expected: Counter, actual: Counter) -> str:
    missing = (expected - actual).most_common(5)
    extra = (actual - expected).most_common(5)
    return f"missing={missing} extra={extra}"


def validate_mobile_budget(total_bytes: int) -> None:
    if total_bytes < MOBILE_MIN_BYTES or total_bytes > MOBILE_MAX_BYTES:
        raise ValidationError(
            f"mobile sr/*.conf total {total_bytes} bytes outside "
            f"[{MOBILE_MIN_BYTES}, {MOBILE_MAX_BYTES}]"
        )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValidationError(f"{req.full_url}: unexpected HTTP redirect {code} to {newurl}")


def _read_http(upstream_path: str) -> bytes:
    url = f"{HTTP_BASE}/{upstream_path}"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(_NoRedirectHandler)
    with opener.open(request, timeout=30) as response:
        if response.status != 200:
            raise ValidationError(f"{url}: unexpected HTTP status {response.status}")
        if response.geturl() != url:
            raise ValidationError(f"{url}: redirected to {response.geturl()}")
        data = response.read(HTTP_MAX_BYTES + 1)
    if len(data) > HTTP_MAX_BYTES:
        raise ValidationError(f"{url}: file exceeds {HTTP_MAX_BYTES} bytes")
    return data


def _read_source(source_dir: Path | None, from_http: bool) -> Callable[[str], bytes]:
    if from_http:
        return _read_http
    if source_dir is None:
        raise ValidationError("source_dir or from_http is required")
    if not source_dir.is_dir():
        raise ValidationError(f"source directory not found: {source_dir}")

    def read(upstream_path: str) -> bytes:
        path = source_dir / upstream_path
        if not path.is_file():
            raise ValidationError(f"missing upstream file: {path}")
        return path.read_bytes()

    return read


def _run_mihomo(command: list[str]) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(command, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed with exit code {proc.returncode}: {' '.join(command)}\n"
            f"{proc.stderr.strip()}"
        )
    return proc


def _mihomo_version(mihomo: str) -> str:
    proc = _run_mihomo([mihomo, "-v"])
    output = proc.stdout.strip() or proc.stderr.strip()
    if not output:
        raise RuntimeError(f"{mihomo} -v produced no version output")
    return output.splitlines()[0]


def _render_index(manifest: dict, manifest_bytes_len: int, manifest_sha256: str) -> str:
    file_rows = []
    for path in sorted(TARGET_PATHS):
        meta = manifest["files"][path]
        escaped_path = html.escape(path, quote=True)
        full_sha = html.escape(meta["sha256"], quote=True)
        file_rows.append(
            "<tr>"
            f'<td><a href="{escaped_path}"><code>{html.escape(path)}</code></a></td>'
            f"<td>{meta['rule_count']}</td>"
            f"<td>{meta['bytes']}</td>"
            f"<td>{html.escape(meta['license'])}</td>"
            f'<td><code title="{full_sha}">{meta["sha256"][:12]}</code></td>'
            "</tr>"
        )
    file_rows.append(
        "<tr>"
        '<td><a href="manifest.json"><code>manifest.json</code></a></td>'
        "<td>-</td>"
        f"<td>{manifest_bytes_len}</td>"
        "<td>-</td>"
        f'<td><code title="{html.escape(manifest_sha256, quote=True)}">{manifest_sha256[:12]}</code></td>'
        "</tr>"
    )
    commit = manifest["upstream_commit"]
    commit_text = html.escape(commit) if commit is not None else "(not set)"
    version = html.escape(manifest["mihomo_version"])
    rows_html = "\n".join(file_rows)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sukka-ruleset-mrs</title>
<style>
body {{ font-family: system-ui, -apple-system, sans-serif; line-height: 1.5; margin: 0 auto; max-width: 960px; padding: 1.5rem; color: #1f2328; background: #fff; }}
h1 {{ margin-bottom: 0.25rem; }}
a {{ color: #0969da; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9em; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
th, td {{ border: 1px solid #d0d7de; padding: 0.4rem 0.6rem; text-align: left; vertical-align: top; }}
th {{ background: #f6f8fa; }}
.meta {{ color: #57606a; }}
</style>
</head>
<body>
<main>
<h1>sukka-ruleset-mrs</h1>
<p>Public mirror of a pure-whitelist subset of the Sukka Ruleset compiled for mihomo (MRS/classical) and Shadowrocket (Surge List format). Rule data, headers, and licenses originate from <a href="https://github.com/SukkaLab/ruleset.skk.moe">SukkaLab/ruleset.skk.moe</a>, maintained by <a href="https://skk.moe">Sukka</a>, with upstream rules in <a href="https://github.com/SukkaW/Surge">SukkaW/Surge</a>. Source code and build workflow: <a href="https://github.com/Zhzy223/sukka-ruleset-mrs">Zhzy223/sukka-ruleset-mrs</a>.</p>
<p>Dual license: <code>AGPL-3.0</code> for code and general rule sets; <code>CC BY-SA 2.0</code> for the Mainland China CIDR data sets. See <a href="LICENSE">LICENSE</a>, <a href="NOTICE">NOTICE</a>, and each file header.</p>
<p class="meta">Upstream commit: <code>{commit_text}</code><br>
mihomo version: <code>{version}</code><br>
Mobile SR total bytes: <code>{manifest["mobile_total_bytes"]}</code></p>
<table>
<thead>
<tr><th>File</th><th>Rules</th><th>Bytes</th><th>License</th><th>SHA-256 (short)</th></tr>
</thead>
<tbody>
{rows_html}
</tbody>
</table>
</main>
</body>
</html>
"""


def verify_dir(out_dir: Path | str) -> dict:
    out = Path(out_dir)
    if not out.is_dir():
        raise ValidationError(f"output directory not found: {out}")
    manifest_path = out / "manifest.json"
    if not manifest_path.is_file():
        raise ValidationError(f"missing manifest.json in {out}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"invalid manifest.json: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValidationError("manifest.json: unsupported or missing schema_version")
    sha_map = manifest.get("sha256")
    files = manifest.get("files")
    expected_paths = set(TARGET_PATHS)
    if not isinstance(sha_map, dict) or set(sha_map) != expected_paths:
        raise ValidationError("manifest.json: sha256 keys do not match the expected rule files")
    if not isinstance(files, dict) or set(files) != expected_paths:
        raise ValidationError("manifest.json: files keys do not match the expected rule files")
    expected_meta_keys = {"bytes", "rule_count", "license", "upstream_path", "sha256"}
    for path in TARGET_PATHS:
        meta = files[path]
        if not isinstance(meta, dict) or set(meta) != expected_meta_keys:
            raise ValidationError(f"manifest.json: malformed metadata for {path}")
        if meta["sha256"] != sha_map[path]:
            raise ValidationError(f"manifest.json: conflicting sha256 for {path}")
        file_path = out / path
        if not file_path.is_file():
            raise ValidationError(f"missing output file: {path}")
        data = file_path.read_bytes()
        actual_sha = _sha256_hex(data)
        if len(data) != meta["bytes"]:
            raise ValidationError(
                f"{path}: byte size mismatch (manifest {meta['bytes']}, actual {len(data)})"
            )
        if actual_sha != meta["sha256"]:
            raise ValidationError(
                f"{path}: sha256 mismatch (manifest {meta['sha256']}, actual {actual_sha})"
            )
    for required in ("index.html", ".nojekyll"):
        if not (out / required).is_file():
            raise ValidationError(f"missing required file: {required}")
    if (out / "index.html").stat().st_size == 0:
        raise ValidationError("index.html is empty")
    mobile_total = sum(files[spec.sr_output]["bytes"] for spec in RULE_SETS if spec.sr_output)
    if manifest.get("mobile_total_bytes") != mobile_total:
        raise ValidationError("manifest.json: mobile_total_bytes does not match sr/*.conf sizes")
    allowed = expected_paths | {"manifest.json", "index.html", ".nojekyll", "LICENSE", "NOTICE"}
    found = {path.relative_to(out).as_posix() for path in out.rglob("*") if path.is_file()}
    extra = sorted(found - allowed)
    if extra:
        raise ValidationError(f"unexpected extra files in output: {', '.join(extra)}")
    return manifest


def validate_inputs(
    clash_raw: dict[str, bytes],
    list_raw: dict[str, bytes],
) -> tuple[dict[str, list[str]], dict[str, list[str]], int]:
    clash_rows: dict[str, list[str]] = {}
    list_rows: dict[str, list[str]] = {}
    for spec in RULE_SETS:
        clash_path = f"Clash/{spec.item}.txt"
        rows = _parse_rule_file(clash_raw[spec.item], upstream_path=clash_path, title=spec.title)
        for row in rows:
            _validate_row(spec, "clash", row, clash_path)
        clash_rows[spec.item] = rows
        if spec.sr_output:
            list_path = f"List/{spec.item}.conf"
            rows_list = _parse_rule_file(list_raw[spec.item], upstream_path=list_path, title=spec.title)
            for row in rows_list:
                _validate_row(spec, "list", row, list_path)
            list_rows[spec.item] = rows_list
    _check_parity(clash_rows, list_rows)
    mobile_total = sum(len(list_raw[spec.item]) for spec in RULE_SETS if spec.sr_output)
    validate_mobile_budget(mobile_total)
    return clash_rows, list_rows, mobile_total


def _check_parity(clash_rows: dict[str, list[str]], list_rows: dict[str, list[str]]) -> None:
    for spec in RULE_SETS:
        if not spec.sr_output:
            continue
        clash_counter = Counter(clash_rows[spec.item])
        if spec.item == "domainset/apple_cdn":
            expected_list = Counter(
                ("+" + row if row.startswith(".") else row) for row in list_rows[spec.item]
            )
        else:
            expected_list = Counter(
                row for row in list_rows[spec.item] if not row.startswith("USER-AGENT,")
            )
        if expected_list != clash_counter:
            raise ValidationError(
                f"{spec.item}: List/Clash parity mismatch: "
                f"{_format_counter_diff(clash_counter, expected_list)}"
            )


def _load_raw_inputs(reader: Callable[[str], bytes]) -> tuple[dict[str, bytes], dict[str, bytes]]:
    clash_raw = {spec.item: reader(f"Clash/{spec.item}.txt") for spec in RULE_SETS}
    list_raw = {
        spec.item: reader(f"List/{spec.item}.conf") for spec in RULE_SETS if spec.sr_output
    }
    return clash_raw, list_raw


def _compile_mrs(
    spec: RuleSetSpec,
    raw_bytes: bytes,
    expected_rows: list[str],
    mihomo: str,
    work: Path,
    mrs_path: Path,
) -> None:
    stem = spec.item.replace("/", "_")
    src_path = work / f"{stem}.txt"
    src_path.write_bytes(raw_bytes)
    mrs_path.parent.mkdir(parents=True, exist_ok=True)
    _run_mihomo([mihomo, "convert-ruleset", spec.mihomo_kind, "text", str(src_path), str(mrs_path)])
    if not mrs_path.is_file() or mrs_path.stat().st_size == 0:
        raise RuntimeError(f"mihomo produced no binary output for {spec.item}")
    decoded_path = work / f"{stem}.decoded.txt"
    _run_mihomo([mihomo, "convert-ruleset", spec.mihomo_kind, "mrs", str(mrs_path), str(decoded_path)])
    decoded_rows = [
        line for line in decoded_path.read_bytes().decode("utf-8").splitlines() if line
    ]
    if Counter(decoded_rows) != Counter(expected_rows):
        raise ValidationError(
            f"{spec.item}: mihomo round-trip mismatch: "
            f"{_format_counter_diff(Counter(expected_rows), Counter(decoded_rows))}"
        )


def _populate_stage(
    stage: Path,
    clash_raw: dict[str, bytes],
    clash_rows: dict[str, list[str]],
    list_raw: dict[str, bytes],
    list_rows: dict[str, list[str]],
    mobile_total: int,
    mihomo: str,
    upstream_commit: str | None,
) -> dict:
    work = stage / "_work"
    work.mkdir()
    mihomo_version = _mihomo_version(mihomo)
    metadata: dict[str, tuple[int, str, str]] = {}
    for spec in RULE_SETS:
        clash_path = f"Clash/{spec.item}.txt"
        output_path = stage / spec.mihomo_output
        if spec.mihomo_kind == "classical":
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_bytes(clash_raw[spec.item])
        else:
            _compile_mrs(spec, clash_raw[spec.item], clash_rows[spec.item], mihomo, work, output_path)
        metadata[spec.mihomo_output] = (len(clash_rows[spec.item]), spec.license_id, clash_path)
        if spec.sr_output:
            list_path = f"List/{spec.item}.conf"
            sr_path = stage / spec.sr_output
            sr_path.parent.mkdir(parents=True, exist_ok=True)
            sr_path.write_bytes(list_raw[spec.item])
            metadata[spec.sr_output] = (len(list_rows[spec.item]), spec.license_id, list_path)
    shutil.rmtree(work)

    sha_map: dict[str, str] = {}
    files_manifest: dict[str, dict] = {}
    for path in TARGET_PATHS:
        data = (stage / path).read_bytes()
        digest = _sha256_hex(data)
        rule_count, license_id, upstream_path = metadata[path]
        sha_map[path] = digest
        files_manifest[path] = {
            "bytes": len(data),
            "rule_count": rule_count,
            "license": license_id,
            "upstream_path": upstream_path,
            "sha256": digest,
        }
    manifest = {
        "schema_version": 1,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_commit": upstream_commit,
        "builder_sha256": _sha256_hex(Path(__file__).resolve().read_bytes()),
        "mihomo_version": mihomo_version,
        "mobile_total_bytes": mobile_total,
        "sha256": sha_map,
        "files": files_manifest,
    }
    manifest_bytes = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    (stage / "manifest.json").write_bytes(manifest_bytes)
    index_html = _render_index(manifest, len(manifest_bytes), _sha256_hex(manifest_bytes))
    (stage / "index.html").write_text(index_html, encoding="utf-8")
    (stage / ".nojekyll").write_bytes(b"")
    verify_dir(stage)
    return manifest


def build_rules(
    *,
    out_dir: Path | str,
    source_dir: Path | str | None = None,
    from_http: bool = False,
    mihomo: str = "mihomo",
    upstream_commit: str | None = None,
) -> dict:
    if from_http and source_dir is not None:
        raise ValidationError("source_dir and from_http are mutually exclusive")
    if not from_http and source_dir is None:
        raise ValidationError("either source_dir or from_http is required")
    if upstream_commit == "":
        upstream_commit = None
    reader = _read_source(Path(source_dir) if source_dir is not None else None, from_http)
    clash_raw, list_raw = _load_raw_inputs(reader)
    clash_rows, list_rows, mobile_total = validate_inputs(clash_raw, list_raw)

    out = Path(out_dir).resolve()
    if out.exists() and not out.is_dir():
        raise ValidationError(f"output path exists and is not a directory: {out}")
    out.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{out.name}.staging-", dir=str(out.parent)))
    moved = False
    backup: Path | None = None
    try:
        manifest = _populate_stage(
            stage, clash_raw, clash_rows, list_raw, list_rows, mobile_total, mihomo, upstream_commit
        )
        if out.exists():
            backup = out.parent / f".{out.name}.backup-{uuid.uuid4().hex}"
            out.rename(backup)
        try:
            stage.rename(out)
        except Exception:
            if backup is not None and backup.exists():
                backup.rename(out)
            raise
        moved = True
        if backup is not None and backup.exists():
            shutil.rmtree(backup)
        return manifest
    finally:
        if not moved and stage.exists():
            shutil.rmtree(stage, ignore_errors=True)
        if backup is not None and backup.exists() and out.exists():
            shutil.rmtree(backup, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="build_rules.py")
    subparsers = parser.add_subparsers(dest="command", required=True)
    build_parser = subparsers.add_parser("build")
    source_group = build_parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--source-dir")
    source_group.add_argument("--from-http", action="store_true")
    build_parser.add_argument("--mihomo", default="mihomo")
    build_parser.add_argument("--out-dir", required=True)
    build_parser.add_argument("--upstream-commit", default=None)
    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            build_rules(
                source_dir=args.source_dir,
                from_http=args.from_http,
                mihomo=args.mihomo,
                out_dir=args.out_dir,
                upstream_commit=args.upstream_commit,
            )
            print(f"Built {len(TARGET_PATHS)} rule files into {Path(args.out_dir).resolve()}")
        else:
            manifest = verify_dir(args.out_dir)
            print(f"Verified {len(TARGET_PATHS)} rule files in {Path(args.out_dir).resolve()} (upstream {manifest['upstream_commit']})")
    except (ValidationError, OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
