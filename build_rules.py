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
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


UPSTREAM_REPO = "https://github.com/SukkaLab/ruleset.skk.moe"
SCHEMA_VERSION = 2
SIDES = ("Clash", "List")
LAYERS = ("domainset", "non_ip", "ip")
# Non-Git snapshots cannot prove completeness via an upstream Git tree.
REQUIRED_MRS = frozenset(
    f"mihomo/domainset/{name}.mrs" for name in (
        "apple_cdn", "cdn", "download", "game-download", "icloud_private_relay",
        "reject", "reject_extra", "reject_phishing", "speedtest",
    )
) | {"mihomo/ip/china_ip.mrs", "mihomo/ip/china_ip_ipv6.mrs"}
MIN_MIHOMO_MRS = len(REQUIRED_MRS)
MIN_MIHOMO_TXT = 56
MIN_SR_CONF = 67

DEPRECATED_TITLE = "# Sukka's Ruleset - Deprecated"
TITLE_PREFIX = "# Sukka's Ruleset - "
DOMAIN_LABEL_RE = re.compile(r"[A-Za-z0-9_-]+")
WILDCARD_LABEL_RE = re.compile(r"[A-Za-z0-9_?*-]+")
SIZE_LINE_RE = re.compile(r"# Size: (\d+)")
LICENSE_LINE_RE = re.compile(r"# License: (.+)")
EOF_LINE_RE = re.compile(r"#+ EOF #+")
HEADER_BAR_RE = re.compile(r"#{3,}")
ASN_RE = re.compile(r"(?:AS)?\d+")
PORT_RE = re.compile(r"\d+(?:-\d+)?")

LICENSE_IDS = {
    "AGPL 3.0": "AGPL-3.0",
    "CC BY-SA 2.0": "CC BY-SA 2.0",
}

CLASH_RULE_TYPES = frozenset(
    {
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-WILDCARD",
        "IP-CIDR",
        "IP-CIDR6",
        "IP-ASN",
        "PROCESS-NAME",
        "DST-PORT",
        "SRC-PORT",
        "GEOIP",
        "AND",
        "OR",
        "NOT",
    }
)
SR_RULE_TYPES = frozenset(
    {
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-WILDCARD",
        "IP-CIDR",
        "IP-CIDR6",
        "IP-ASN",
        "USER-AGENT",
        "PROCESS-NAME",
        "URL-REGEX",
        "DEST-PORT",
        "GEOIP",
        "SRC-IP",
        "PROTOCOL",
        "AND",
        "OR",
        "NOT",
    }
)


class ValidationError(ValueError):
    pass


@dataclass(frozen=True)
class RuleFileSpec:
    upstream_path: str
    side: str
    layer: str
    stem: str
    output_path: str
    behavior: str
    format: str
    validation_kind: str


@dataclass(frozen=True)
class ParsedRuleFile:
    spec: RuleFileSpec
    deprecated: bool
    rows: tuple[str, ...]
    license: str | None

    @property
    def rule_count(self) -> int:
        return len(self.rows)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_CLASH_IP_VALIDATION = {
    "china_ip": "clash-ipv4-cidr",
    "china_ip_ipv6": "clash-ipv6-cidr",
}


def _validate_side_layer(upstream_path: str, side: str, layer: str) -> None:
    if side not in SIDES:
        raise ValidationError(f"{upstream_path}: unsupported upstream side {side!r}")
    if layer not in LAYERS:
        raise ValidationError(f"{upstream_path}: unsupported upstream layer {layer!r}")


def _extract_stem(upstream_path: str, side: str, filename: str) -> str:
    extension = ".txt" if side == "Clash" else ".conf"
    if not filename.endswith(extension):
        raise ValidationError(f"{upstream_path}: expected a {extension} file")
    stem = filename.removesuffix(extension)
    if not stem:
        raise ValidationError(f"{upstream_path}: empty rule set name")
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", stem):
        raise ValidationError(f"{upstream_path}: unsafe rule set name")
    return stem


def _split_upstream_path(upstream_path: str) -> tuple[str, str, str]:
    parts = PurePosixPath(upstream_path).parts
    if len(parts) != 3:
        raise ValidationError(f"{upstream_path}: unexpected upstream path")
    side, layer, filename = parts
    _validate_side_layer(upstream_path, side, layer)
    return side, layer, _extract_stem(upstream_path, side, filename)


def _clash_spec(upstream_path: str, layer: str, stem: str) -> RuleFileSpec:
    if layer == "domainset":
        return RuleFileSpec(
            upstream_path=upstream_path,
            side="Clash",
            layer=layer,
            stem=stem,
            output_path=f"mihomo/domainset/{stem}.mrs",
            behavior="domain",
            format="mrs",
            validation_kind="clash-domain",
        )
    if layer == "ip" and stem in _CLASH_IP_VALIDATION:
        return RuleFileSpec(
            upstream_path=upstream_path,
            side="Clash",
            layer=layer,
            stem=stem,
            output_path=f"mihomo/ip/{stem}.mrs",
            behavior="ipcidr",
            format="mrs",
            validation_kind=_CLASH_IP_VALIDATION[stem],
        )
    return RuleFileSpec(
        upstream_path=upstream_path,
        side="Clash",
        layer=layer,
        stem=stem,
        output_path=f"mihomo/{layer}/{stem}.txt",
        behavior="classical",
        format="text",
        validation_kind="clash-rules",
    )


def _list_spec(upstream_path: str, layer: str, stem: str) -> RuleFileSpec:
    behavior = "domain-set" if layer == "domainset" else "rule-set"
    validation_kind = "list-domainset" if layer == "domainset" else "sr-rules"
    return RuleFileSpec(
        upstream_path=upstream_path,
        side="List",
        layer=layer,
        stem=stem,
        output_path=f"sr/{layer}/{stem}.conf",
        behavior=behavior,
        format="conf",
        validation_kind=validation_kind,
    )


def spec_for_upstream_path(upstream_path: str) -> RuleFileSpec:
    side, layer, stem = _split_upstream_path(upstream_path)
    if side == "Clash":
        return _clash_spec(upstream_path, layer, stem)
    return _list_spec(upstream_path, layer, stem)


def validate_domain(value: str, *, label: str, allow_wildcard: bool = False) -> None:
    if not value:
        raise ValidationError(f"{label}: empty domain")
    if len(value) > 253:
        raise ValidationError(
            f"{label}: domain exceeds 253 characters ({len(value)}): {value[:64]}..."
        )
    pattern = WILDCARD_LABEL_RE if allow_wildcard else DOMAIN_LABEL_RE
    for part in value.split("."):
        if len(part) > 63 or not pattern.fullmatch(part):
            raise ValidationError(f"{label}: invalid domain {value!r}")


def validate_cidr(value: str, *, version: int, label: str) -> None:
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


_DOMAIN_RULE_TYPES = frozenset(
    {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}
)
_NETWORK_RULE_TYPES = frozenset({"IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"})
_TRANSPORT_RULE_TYPES = frozenset(
    {"DST-PORT", "SRC-PORT", "DEST-PORT", "SRC-IP", "PROTOCOL"}
)
_PAYLOAD_RULE_TYPES = frozenset({"USER-AGENT", "URL-REGEX", "PROCESS-NAME"})
_LOGIC_RULE_TYPES = frozenset({"AND", "OR", "NOT"})


def _validate_no_resolve_flag(
    rule_type: str, parts: list[str], label: str, *, require_value: bool
) -> None:
    if len(parts) not in (2, 3) or (require_value and not parts[1]):
        raise ValidationError(f"{label}: malformed {rule_type} rule")
    if len(parts) == 3 and parts[2] != "no-resolve":
        raise ValidationError(f"{label}: unsupported {rule_type} flag {parts[2]!r}")


def _validate_domain_rule(rule_type: str, parts: list[str], label: str) -> None:
    if len(parts) != 2 or not parts[1]:
        raise ValidationError(f"{label}: malformed {rule_type} rule")
    if rule_type != "DOMAIN-KEYWORD":
        validate_domain(
            parts[1], label=label, allow_wildcard=rule_type == "DOMAIN-WILDCARD"
        )


def _validate_network_rule(rule_type: str, parts: list[str], label: str) -> None:
    _validate_no_resolve_flag(rule_type, parts, label, require_value=rule_type == "GEOIP")
    if rule_type in ("IP-CIDR", "IP-CIDR6"):
        version = 4 if rule_type == "IP-CIDR" else 6
        validate_cidr(parts[1], version=version, label=label)
    elif rule_type == "IP-ASN" and not ASN_RE.fullmatch(parts[1]):
        raise ValidationError(f"{label}: malformed IP-ASN value {parts[1]!r}")


def _validate_port_rule(rule_type: str, parts: list[str], label: str) -> None:
    if len(parts) != 2 or not PORT_RE.fullmatch(parts[1]):
        raise ValidationError(f"{label}: malformed {rule_type} rule")
    ports = [int(port) for port in parts[1].split("-")]
    if not 1 <= ports[0] <= ports[-1] <= 65535:
        raise ValidationError(f"{label}: invalid port range")


def _validate_src_ip_rule(parts: list[str], label: str) -> None:
    if len(parts) != 2:
        raise ValidationError(f"{label}: invalid source")
    try:
        ipaddress.ip_network(parts[1], strict=False)
    except ValueError as exc:
        raise ValidationError(f"{label}: invalid source") from exc


def _validate_transport_rule(rule_type: str, parts: list[str], label: str) -> None:
    if rule_type == "SRC-IP":
        _validate_src_ip_rule(parts, label)
    elif rule_type == "PROTOCOL":
        if len(parts) != 2 or not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", parts[1]):
            raise ValidationError(f"{label}: invalid protocol")
    else:
        _validate_port_rule(rule_type, parts, label)


def _validate_payload_rule(
    rule_type: str, row: str, parts: list[str], label: str
) -> None:
    if len(parts) < 2 or not row.partition(",")[2]:
        raise ValidationError(f"{label}: malformed {rule_type} rule")


def _validate_logic_rule(
    spec: RuleFileSpec,
    rule_type: str,
    row: str,
    upstream_path: str,
    label: str,
) -> None:
    expression = row.partition(",")[2].strip()
    if not re.fullmatch(r"\(\s*\([^()]+\)(?:\s*,\s*\([^()]+\))*\s*\)", expression):
        raise ValidationError(f"{label}: malformed {rule_type} rule")
    children = re.findall(r"\(([^()]+)\)", expression)
    if (len(children) == 1) != (rule_type == "NOT"):
        raise ValidationError(f"{label}: invalid operand count")
    for child in children:
        _validate_rule_row(spec, child.strip(), upstream_path)


def _validate_typed_rule_row(
    spec: RuleFileSpec, row: str, upstream_path: str, label: str
) -> None:
    allowed_types = CLASH_RULE_TYPES if spec.validation_kind == "clash-rules" else SR_RULE_TYPES
    parts = row.split(",")
    rule_type = parts[0]
    if rule_type not in allowed_types:
        raise ValidationError(f"{label}: disallowed or unknown rule type {rule_type!r}")
    if rule_type in _DOMAIN_RULE_TYPES:
        _validate_domain_rule(rule_type, parts, label)
    elif rule_type in _NETWORK_RULE_TYPES:
        _validate_network_rule(rule_type, parts, label)
    elif rule_type in _TRANSPORT_RULE_TYPES:
        _validate_transport_rule(rule_type, parts, label)
    elif rule_type in _PAYLOAD_RULE_TYPES:
        _validate_payload_rule(rule_type, row, parts, label)
    elif rule_type in _LOGIC_RULE_TYPES:
        _validate_logic_rule(spec, rule_type, row, upstream_path, label)


def _validate_rule_row(spec: RuleFileSpec, row: str, upstream_path: str) -> None:
    label = f"{upstream_path}: {row!r}"
    kind = spec.validation_kind
    if kind in ("clash-domain", "list-domainset"):
        prefix = "+." if kind == "clash-domain" else "."
        validate_domain(row.removeprefix(prefix), label=label)
        return
    if kind in ("clash-ipv4-cidr", "clash-ipv6-cidr"):
        version = 4 if kind == "clash-ipv4-cidr" else 6
        validate_cidr(row, version=version, label=label)
        return
    _validate_typed_rule_row(spec, row, upstream_path, label)


def validate_rows(spec: RuleFileSpec, rows: tuple[str, ...] | list[str]) -> None:
    for row in rows:
        _validate_rule_row(spec, row, spec.upstream_path)


def _decode_rule_lines(raw: bytes, upstream_path: str) -> list[str]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"{upstream_path}: invalid UTF-8: {exc}") from exc
    lines = text.splitlines()
    if not lines:
        raise ValidationError(f"{upstream_path}: empty file")
    return lines


def _deprecated_rule_file(
    spec: RuleFileSpec, lines: list[str], upstream_path: str
) -> ParsedRuleFile | None:
    if not any(line.strip() == DEPRECATED_TITLE for line in lines[:4]):
        return None
    all_rows = [line for line in lines if line.strip() and not line.strip().startswith("#")]
    if all_rows:
        return None
    return ParsedRuleFile(spec=spec, deprecated=True, rows=(), license=None)


def _validate_rule_envelope(lines: list[str], upstream_path: str) -> None:
    if not any(line.strip().startswith(TITLE_PREFIX) for line in lines[:4]):
        raise ValidationError(
            f"{upstream_path}: missing title line ({TITLE_PREFIX}...) in first 4 lines"
        )
    if not EOF_LINE_RE.fullmatch(lines[-1]):
        raise ValidationError(f"{upstream_path}: last line is not an EOF marker")


def _header_matches(lines: list[str], pattern: re.Pattern[str]) -> list[str]:
    matches: list[str] = []
    for line in lines[:10]:
        match = pattern.fullmatch(line.strip())
        if match:
            matches.append(match.group(1).strip())
    return matches


def _parse_license(lines: list[str], upstream_path: str) -> str:
    license_matches = _header_matches(lines, LICENSE_LINE_RE)
    if len(license_matches) != 1:
        raise ValidationError(
            f"{upstream_path}: expected exactly one # License header in first 10 lines"
        )
    license_raw = license_matches[0]
    if license_raw not in LICENSE_IDS:
        raise ValidationError(f"{upstream_path}: unknown license {license_raw!r}")
    return LICENSE_IDS[license_raw]


def _parse_size(lines: list[str], upstream_path: str) -> int:
    size_matches = _header_matches(lines, SIZE_LINE_RE)
    if len(size_matches) != 1:
        raise ValidationError(
            f"{upstream_path}: expected exactly one valid # Size header in first 10 lines"
        )
    return int(size_matches[0])


def _find_header_end(lines: list[str], upstream_path: str) -> int:
    bars = [
        index
        for index, line in enumerate(lines)
        if HEADER_BAR_RE.fullmatch(line.strip())
    ]
    if len(bars) < 2:
        raise ValidationError(f"{upstream_path}: missing header bars")
    header_end = bars[1]
    if any(
        line.strip() and not line.lstrip().startswith("#")
        for line in lines[:header_end]
    ):
        raise ValidationError(f"{upstream_path}: non-comment in header")
    if header_end >= len(lines) - 1:
        raise ValidationError(f"{upstream_path}: no rule rows")
    return header_end


# The new upstream pipeline dropped its synthetic DOMAIN marker from
# these text-only sets. Keep their URLs and bytes, never synthesize rules.
KNOWN_EMPTY_TEXT = frozenset(
    f"{side}/ip/stream_{region}.{ext}"
    for side, ext in (("Clash", "txt"), ("List", "conf"))
    for region in ("eu", "hk", "jp", "kr", "tw", "us")
) | {"Clash/non_ip/cloudmounter.txt", "Clash/non_ip/reject-url-regex.txt"}


def _collect_rule_rows(
    lines: list[str], header_end: int, upstream_path: str
) -> tuple[list[str], int]:
    body_count = 0
    rows: list[str] = []
    for line in lines[header_end + 1 : -1]:
        stripped = line.strip()
        if not stripped:
            continue
        body_count += 1
        if stripped.startswith("#"):
            continue
        rows.append(stripped)
    if not rows:
        raise ValidationError(f"{upstream_path}: no rule rows")
    return rows, body_count


def _validate_size_bounds(
    size_header: int, rule_count: int, body_count: int, upstream_path: str
) -> None:
    if size_header < rule_count:
        raise ValidationError(
            f"{upstream_path}: # Size {size_header} is smaller than rule count {rule_count}"
        )
    if size_header > body_count:
        raise ValidationError(
            f"{upstream_path}: # Size {size_header} exceeds body line count {body_count}"
        )


def parse_and_validate_file(raw: bytes, *, upstream_path: str) -> ParsedRuleFile:
    spec = spec_for_upstream_path(upstream_path)
    lines = _decode_rule_lines(raw, upstream_path)
    deprecated = _deprecated_rule_file(spec, lines, upstream_path)
    if deprecated is not None:
        return deprecated
    _validate_rule_envelope(lines, upstream_path)
    license_id = _parse_license(lines, upstream_path)
    size_header = _parse_size(lines, upstream_path)
    header_end = _find_header_end(lines, upstream_path)
    if (size_header == 0 and upstream_path in KNOWN_EMPTY_TEXT
            and header_end == len(lines) - 2
            and lines[-1] == "################## EOF ##################"):
        rows, body_count = [], 0
    else:
        rows, body_count = _collect_rule_rows(lines, header_end, upstream_path)
    _validate_size_bounds(size_header, len(rows), body_count, upstream_path)
    validated_rows = tuple(rows)
    validate_rows(spec, validated_rows)
    return ParsedRuleFile(
        spec=spec,
        deprecated=False,
        rows=validated_rows,
        license=license_id,
    )


def discover_upstream_files(source_dir: Path) -> list[tuple[str, Path]]:
    root = Path(source_dir)
    if not root.is_dir():
        raise ValidationError(f"source directory not found: {root}")
    discovered: list[tuple[str, Path]] = []
    for side, extension in (("Clash", ".txt"), ("List", ".conf")):
        for layer in LAYERS:
            directory = root / side / layer
            if not directory.is_dir():
                continue
            for path in sorted(directory.glob(f"*{extension}")):
                if path.is_file():
                    relative_path = f"{side}/{layer}/{path.name}"
                    discovered.append((relative_path, path))
    discovered.sort()
    return discovered


def _validate_count_minimums(mrs_count: int, txt_count: int, sr_count: int) -> None:
    for label, count, minimum in (
        ("mihomo .mrs", mrs_count, MIN_MIHOMO_MRS),
        ("mihomo .txt", txt_count, MIN_MIHOMO_TXT),
        ("sr .conf", sr_count, MIN_SR_CONF),
    ):
        if count < minimum:
            raise ValidationError(f"{label} count {count} is below minimum {minimum}")


def _is_git_repo(root: Path) -> bool:
    return (root / ".git").exists()


def _run_git(root: Path, args: list[str], *, timeout: int = 30) -> bytes:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValidationError(
            f"git command timed out after {timeout}s: {' '.join(args)}"
        ) from exc
    except OSError as exc:
        raise ValidationError(f"failed to execute git: {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValidationError(f"git command failed ({' '.join(args)}): {stderr}")
    return proc.stdout


def _resolve_git_commit(root: Path, upstream_commit: str | None) -> str:
    toplevel_raw = (
        _run_git(root, ["rev-parse", "--show-toplevel"])
        .decode("utf-8", errors="replace")
        .strip()
    )
    if Path(toplevel_raw).resolve() != root.resolve():
        raise ValidationError(f"{root}: git repository root mismatch ({toplevel_raw})")
    ref = _commit_ref(upstream_commit)
    resolved = (
        _run_git(
            root,
            ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
        )
        .decode("utf-8", errors="replace")
        .strip()
    )
    if not _is_commit_sha(resolved):
        raise ValidationError(f"{root}: resolved invalid commit {resolved!r}")
    if upstream_commit is not None and resolved != upstream_commit:
        raise ValidationError(
            f"{root}: commit {upstream_commit} resolved to {resolved}"
        )
    return resolved


def _commit_ref(upstream_commit: str | None) -> str:
    if upstream_commit is None:
        return "HEAD"
    if not _is_commit_sha(upstream_commit):
        raise ValidationError(f"invalid upstream_commit {upstream_commit!r}")
    return upstream_commit


def _git_blob_sha(data: bytes, *, hex_len: int) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    if hex_len == 40:
        return hashlib.sha1(header + data).hexdigest()
    if hex_len == 64:
        return hashlib.sha256(header + data).hexdigest()
    raise ValidationError(f"unsupported git object hash length: {hex_len}")


def _collect_side_file(root: Path, entry: Path, disk_paths: set[str]) -> None:
    rel = entry.relative_to(root).as_posix()
    if entry.is_symlink():
        raise ValidationError(f"{rel}: symlink is not allowed in git upstream")
    if not entry.is_file():
        raise ValidationError(f"{rel}: non-regular file is not allowed in git upstream")
    disk_paths.add(rel)


def _walk_side_dir(root: Path, side_dir: Path) -> set[str]:
    disk_paths: set[str] = set()
    for dirpath, dirnames, _ in os.walk(side_dir):
        current = Path(dirpath)
        for dirname in dirnames:
            entry = current / dirname
            if entry.is_symlink():
                rel = entry.relative_to(root).as_posix()
                raise ValidationError(f"{rel}: symlink is not allowed in git upstream")
        for entry in current.iterdir():
            if entry.is_dir():
                continue
            _collect_side_file(root, entry, disk_paths)
    return disk_paths


def _collect_side_files(root: Path) -> set[str]:
    disk_paths: set[str] = set()
    for side in SIDES:
        side_dir = root / side
        if side_dir.is_symlink():
            raise ValidationError(f"{side}: symlink is not allowed in git upstream")
        if not side_dir.exists():
            continue
        if not side_dir.is_dir():
            raise ValidationError(f"{side}: expected directory in git upstream")
        disk_paths |= _walk_side_dir(root, side_dir)
    return disk_paths


def _parse_tree_entries(raw_tree: bytes, resolved_commit: str) -> dict[str, str]:
    tree_entries: dict[str, str] = {}
    for record in raw_tree.split(b"\x00"):
        if not record:
            continue
        meta_bytes, path_bytes = record.split(b"\t", 1)
        mode, obj_type, obj_sha = meta_bytes.decode("ascii").split(" ")
        rel_path = path_bytes.decode("utf-8")
        if obj_type != "blob" or mode not in ("100644", "100755"):
            raise ValidationError(
                f"{rel_path}: unsupported git tree entry {mode} {obj_type} in {resolved_commit}"
            )
        tree_entries[rel_path] = obj_sha
    return tree_entries


def _compare_tree_to_disk(
    tree_entries: dict[str, str], disk_paths: set[str], resolved_commit: str
) -> None:
    tree_paths = set(tree_entries)
    missing = sorted(tree_paths - disk_paths)
    if missing:
        preview = ", ".join(missing[:5])
        raise ValidationError(
            f"working copy is missing {len(missing)} file(s) from commit {resolved_commit}: {preview}"
        )
    extra = sorted(disk_paths - tree_paths)
    if extra:
        preview = ", ".join(extra[:5])
        raise ValidationError(
            f"working copy has {len(extra)} unexpected file(s) not in commit {resolved_commit}: {preview}"
        )


def _verify_tree_contents(
    root: Path, tree_entries: dict[str, str], resolved_commit: str
) -> dict[str, bytes]:
    snapshot: dict[str, bytes] = {}
    for rel_path, expected_sha in sorted(tree_entries.items()):
        data = (root / rel_path).read_bytes()
        actual_sha = _git_blob_sha(data, hex_len=len(expected_sha))
        if actual_sha != expected_sha:
            raise ValidationError(
                f"{rel_path}: working copy content differs from commit {resolved_commit}"
            )
        if rel_path.endswith((".txt", ".conf")):
            spec_for_upstream_path(rel_path)
            snapshot[rel_path] = data
    return snapshot


def _verify_git_working_copy(root: Path, upstream_commit: str | None) -> dict[str, bytes]:
    resolved_commit = _resolve_git_commit(root, upstream_commit)
    raw_tree = _run_git(
        root,
        ["ls-tree", "-r", "-z", resolved_commit, "--", *SIDES],
    )
    tree_entries = _parse_tree_entries(raw_tree, resolved_commit)
    disk_paths = _collect_side_files(root)
    _compare_tree_to_disk(tree_entries, disk_paths, resolved_commit)
    return _verify_tree_contents(root, tree_entries, resolved_commit)


def _validate_source_commit(is_git: bool, upstream_commit: str | None) -> None:
    if not is_git and upstream_commit is not None and not _is_commit_sha(upstream_commit):
        raise ValidationError(f"invalid upstream_commit {upstream_commit!r}")


def _parse_source_files(
    source_files: list[tuple[str, Path]],
    *,
    is_git: bool,
    snapshot: dict[str, bytes],
) -> tuple[dict[str, bytes], dict[str, ParsedRuleFile], list[str], list[RuleFileSpec]]:
    raw_files: dict[str, bytes] = {}
    parsed_files: dict[str, ParsedRuleFile] = {}
    skipped_deprecated: list[str] = []
    active_specs: list[RuleFileSpec] = []
    for upstream_path, path in source_files:
        raw = snapshot[upstream_path] if is_git else path.read_bytes()
        parsed = parse_and_validate_file(raw, upstream_path=upstream_path)
        raw_files[upstream_path] = raw
        parsed_files[upstream_path] = parsed
        if parsed.deprecated:
            skipped_deprecated.append(upstream_path)
        else:
            active_specs.append(parsed.spec)
    return raw_files, parsed_files, skipped_deprecated, active_specs


def _load_and_validate_source(
    source_dir: Path,
    *,
    upstream_commit: str | None,
) -> tuple[
    bool,
    list[tuple[str, Path]],
    dict[str, bytes],
    dict[str, ParsedRuleFile],
    list[str],
    list[RuleFileSpec],
]:
    root = Path(source_dir)
    if not root.is_dir():
        raise ValidationError(f"source directory not found: {root}")
    is_git = _is_git_repo(root)
    snapshot: dict[str, bytes] = {}
    if is_git:
        snapshot = _verify_git_working_copy(root, upstream_commit)
    _validate_source_commit(is_git, upstream_commit)
    if is_git:
        source_files = [(name, root / name) for name in snapshot]
    else:
        source_files = discover_upstream_files(root)
    raw_files, parsed_files, skipped_deprecated, active_specs = _parse_source_files(
        source_files, is_git=is_git, snapshot=snapshot
    )
    if not active_specs:
        raise ValidationError(f"no active rule files found in {root}")
    if not is_git:
        validate_minimum_counts(active_specs)
    return is_git, source_files, raw_files, parsed_files, skipped_deprecated, active_specs


def _require_mrs_paths(paths: set[str]) -> None:
    missing = REQUIRED_MRS - paths
    if missing:
        raise ValidationError(f"below minimum MRS inventory: missing {sorted(missing)}")


def validate_minimum_counts(specs: list[RuleFileSpec]) -> None:
    mrs_count = sum(1 for spec in specs if spec.format == "mrs")
    txt_count = sum(1 for spec in specs if spec.format == "text")
    sr_count = sum(1 for spec in specs if spec.format == "conf")
    _validate_count_minimums(mrs_count, txt_count, sr_count)
    _require_mrs_paths({spec.output_path for spec in specs})


def _run_mihomo(command: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"command timed out after {timeout}s: {' '.join(command)}"
        ) from exc
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed with exit code {proc.returncode}: {' '.join(command)}\n"
            f"{proc.stderr.strip()}"
        )
    return proc


def _mihomo_version(mihomo: str) -> str:
    proc = _run_mihomo([mihomo, "-v"], timeout=30)
    output = proc.stdout.strip() or proc.stderr.strip()
    if not output:
        raise RuntimeError(f"{mihomo} -v produced no version output")
    return output.splitlines()[0]


def _coverage(behavior: str, rows) -> set[str]:
    if behavior == "ipcidr":
        networks = (ipaddress.ip_network(row, strict=False) for row in rows)
        return {str(net) for net in ipaddress.collapse_addresses(networks)}
    domains = {row.lower() for row in rows}
    suffixes = {row[2:] for row in domains if row.startswith("+.")}
    result = set()
    for row in domains:
        labels = row.removeprefix("+.").split(".")
        start = 1 if row.startswith("+.") else 0
        if not any(".".join(labels[i:]) in suffixes for i in range(start, len(labels))):
            result.add(row)
    return result


def _verify_mrs_decoded(
    spec: RuleFileSpec,
    expected_rows: tuple[str, ...],
    mihomo: str,
    work: Path,
    mrs_path: Path,
) -> None:
    stem = spec.upstream_path.replace("/", "_").replace(".", "_")
    decoded_path = work / f"{stem}.decoded.txt"
    _run_mihomo(
        [mihomo, "convert-ruleset", spec.behavior, "mrs", str(mrs_path), str(decoded_path)]
    )
    decoded_text = decoded_path.read_bytes().decode("utf-8")
    decoded_rows = [line.strip() for line in decoded_text.splitlines() if line.strip()]
    if not decoded_rows:
        raise ValidationError(f"{spec.upstream_path}: mihomo decoded no rows")
    if len(decoded_rows) > len(expected_rows):
        raise ValidationError(
            f"{spec.upstream_path}: mihomo decoded {len(decoded_rows)} rows "
            f"from {len(expected_rows)} input rows"
        )
    expected_set = {row.lower() for row in expected_rows}
    decoded_set = {row.lower() for row in decoded_rows}
    if expected_set != decoded_set:
        expected_set = _coverage(spec.behavior, expected_set)
        decoded_set = _coverage(spec.behavior, decoded_set)
    if decoded_set != expected_set:
        missing = sorted(expected_set - decoded_set)[:5]
        extra = sorted(decoded_set - expected_set)[:5]
        raise ValidationError(
            f"{spec.upstream_path}: mihomo round-trip mismatch: "
            f"missing={missing} extra={extra}"
        )


def _compile_mrs(
    spec: RuleFileSpec,
    raw_bytes: bytes,
    expected_rows: tuple[str, ...],
    mihomo: str,
    work: Path,
    mrs_path: Path,
) -> None:
    stem = spec.upstream_path.replace("/", "_").replace(".", "_")
    src_path = work / f"{stem}.txt"
    src_path.write_bytes(raw_bytes)
    mrs_path.parent.mkdir(parents=True, exist_ok=True)
    _run_mihomo(
        [mihomo, "convert-ruleset", spec.behavior, "text", str(src_path), str(mrs_path)]
    )
    if not mrs_path.is_file() or mrs_path.stat().st_size == 0:
        raise RuntimeError(f"mihomo produced no binary output for {spec.upstream_path}")
    _verify_mrs_decoded(spec, expected_rows, mihomo, work, mrs_path)


def _render_table(paths: list[str], files_meta: dict[str, dict]) -> str:
    rows = []
    for path in paths:
        meta = files_meta[path]
        escaped_path = html.escape(path, quote=True)
        full_sha = html.escape(meta["sha256"], quote=True)
        rows.append(
            "<tr>"
            f'<td><a href="{escaped_path}"><code>{html.escape(path)}</code></a></td>'
            f"<td><code>{html.escape(meta['behavior'])}</code></td>"
            f"<td><code>{html.escape(meta['format'])}</code></td>"
            f"<td>{meta['rule_count']}</td>"
            f"<td>{meta['bytes']}</td>"
            f"<td>{html.escape(meta['license'])}</td>"
            f'<td><code title="{full_sha}">{meta["sha256"][:12]}</code></td>'
            "</tr>"
        )
    return "\n".join(rows)


def _render_index(manifest: dict) -> str:
    files_meta = manifest["files"]
    counts = manifest["counts"]
    mrs_paths = sorted(path for path in files_meta if path.endswith(".mrs"))
    txt_paths = sorted(path for path in files_meta if path.startswith("mihomo/") and path.endswith(".txt"))
    conf_paths = sorted(path for path in files_meta if path.startswith("sr/"))
    commit = manifest["upstream_commit"]
    commit_text = html.escape(commit) if commit is not None else "(not set)"
    version = html.escape(manifest["mihomo_version"])
    table_head = (
        "<thead>\n"
        "<tr><th>File</th><th>Behavior</th><th>Format</th><th>Rules</th>"
        "<th>Bytes</th><th>License</th><th>SHA-256 (short)</th></tr>\n"
        "</thead>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sukka-ruleset-mrs</title>
<style>
body {{ font-family: system-ui, -apple-system, sans-serif; line-height: 1.5; margin: 0 auto; max-width: 1120px; padding: 1.5rem; color: #1f2328; background: #fff; }}
h1 {{ margin-bottom: 0.25rem; }}
a {{ color: #0969da; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9em; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
th, td {{ border: 1px solid #d0d7de; padding: 0.4rem 0.6rem; text-align: left; vertical-align: top; }}
th, td:not(:first-child) {{ white-space: nowrap; overflow-wrap: normal; }}
th {{ background: #f6f8fa; }}
.meta {{ color: #57606a; }}
.counts {{ padding-left: 1.25rem; }}
main {{ overflow-wrap: anywhere; }}
nav {{ display: flex; gap: 1rem; flex-wrap: wrap; }}
.scroll {{ overflow-x: auto; }}
.scroll table {{ min-width: 48rem; }}
:focus-visible {{ outline: 3px solid currentColor; outline-offset: 2px; }}
@media (max-width: 42rem) {{
  body {{ padding: .75rem; }}
  td:first-child {{ min-width: 14rem; }}
}}
@media (prefers-color-scheme: dark) {{
  body {{ color: #e6edf3; background: #0d1117; }}
  a {{ color: #79c0ff; }}
  th {{ background: #161b22; }}
  th, td {{ border-color: #484f58; }}
  .meta {{ color: #b1bac4; }}
}}
</style>
</head>
<body>
<main>
<h1>sukka-ruleset-mrs</h1>
<nav aria-label="Rule formats"><a href="#mrs">mihomo MRS</a><a href="#txt">mihomo text</a><a href="#conf">Shadowrocket / Surge</a></nav>
<p>Unofficial mirror of active Clash and List rules from <a href="https://github.com/SukkaLab/ruleset.skk.moe">SukkaLab/ruleset.skk.moe</a>, maintained by <a href="https://skk.moe">Sukka</a>. Text files retain their headers. MRS entries link to the original data through the manifest’s upstream path and revision. <a href="https://github.com/SukkaW/Surge">Upstream project</a> · <a href="https://github.com/Zhzy223/sukka-ruleset-mrs">Build source</a></p>
<p>Dual license: <code>AGPL-3.0</code> for code and general rule sets; <code>CC BY-SA 2.0</code> for the Mainland China CIDR data sets. See <a href="LICENSE">LICENSE</a>, <a href="NOTICE">NOTICE</a>, and each file header.</p>
<p class="meta">Upstream commit: <code>{commit_text}</code><br>
mihomo version: <code>{version}</code><br>
Manifest: <a href="manifest.json"><code>manifest.json</code></a></p>
<ul class="counts">
<li>mihomo .mrs: <strong>{counts["mihomo_mrs"]}</strong></li>
<li>mihomo .txt: <strong>{counts["mihomo_txt"]}</strong></li>
<li>Shadowrocket / Surge .conf: <strong>{counts["sr_conf"]}</strong></li>
<li>Total published rule files: <strong>{counts["total"]}</strong></li>
<li>Skipped deprecated upstream files: <strong>{len(manifest["skipped_deprecated"])}</strong></li>
</ul>
<h2 id="mrs">mihomo .mrs</h2>
<div class="scroll" role="region" tabindex="0" aria-labelledby="mrs">
<table>
{table_head}
<tbody>
{_render_table(mrs_paths, files_meta)}
</tbody>
</table>
</div>
<h2 id="txt">mihomo .txt</h2>
<div class="scroll" role="region" tabindex="0" aria-labelledby="txt">
<table>
{table_head}
<tbody>
{_render_table(txt_paths, files_meta)}
</tbody>
</table>
</div>
<h2 id="conf">Shadowrocket / Surge .conf</h2>
<div class="scroll" role="region" tabindex="0" aria-labelledby="conf">
<table>
{table_head}
<tbody>
{_render_table(conf_paths, files_meta)}
</tbody>
</table>
</div>
</main>
</body>
</html>
"""


def _verify_skipped_deprecated(manifest: dict, skipped_deprecated: list[str]) -> None:
    if manifest.get("skipped_deprecated") != sorted(skipped_deprecated):
        raise ValidationError(
            "manifest.json: skipped_deprecated does not match upstream source"
        )


def _expected_outputs(parsed_files: dict[str, ParsedRuleFile]) -> dict[str, ParsedRuleFile]:
    return {
        parsed.spec.output_path: parsed
        for parsed in parsed_files.values()
        if not parsed.deprecated
    }


def _compare_output_paths(actual_paths: set[str], expected_paths: set[str]) -> None:
    missing = sorted(expected_paths - actual_paths)
    if missing:
        raise ValidationError(
            f"output missing {len(missing)} file(s) required by upstream: {', '.join(missing[:5])}"
        )
    extra = sorted(actual_paths - expected_paths)
    if extra:
        raise ValidationError(
            f"output has {len(extra)} unexpected file(s) not in upstream: {', '.join(extra[:5])}"
        )


def _verify_source_metadata(output_path: str, meta: dict, parsed: ParsedRuleFile) -> None:
    spec = parsed.spec
    if (
        meta["upstream_path"] != spec.upstream_path
        or meta["behavior"] != spec.behavior
        or meta["format"] != spec.format
        or meta["license"] != parsed.license
        or meta["rule_count"] != parsed.rule_count
    ):
        raise ValidationError(
            f"{output_path}: metadata does not match upstream {spec.upstream_path}"
        )


def _verify_output_sources(
    out: Path,
    expected_by_output: dict[str, ParsedRuleFile],
    files: dict[str, dict],
    raw_files: dict[str, bytes],
) -> list[tuple[RuleFileSpec, Path, tuple[str, ...]]]:
    mrs_checks: list[tuple[RuleFileSpec, Path, tuple[str, ...]]] = []
    for output_path, parsed in sorted(expected_by_output.items()):
        _verify_source_metadata(output_path, files[output_path], parsed)
        file_path = out / output_path
        if parsed.spec.format == "mrs":
            mrs_checks.append((parsed.spec, file_path, parsed.rows))
        elif file_path.read_bytes() != raw_files[parsed.spec.upstream_path]:
            raise ValidationError(
                f"{output_path}: content differs from upstream {parsed.spec.upstream_path}"
            )
    return mrs_checks


def _verify_against_source(
    out: Path,
    manifest: dict,
    files: dict[str, dict],
    parsed_files: dict[str, ParsedRuleFile],
    raw_files: dict[str, bytes],
    skipped_deprecated: list[str],
    *,
    mihomo: str | None,
) -> None:
    _verify_skipped_deprecated(manifest, skipped_deprecated)
    expected_by_output = _expected_outputs(parsed_files)
    _compare_output_paths(set(files), set(expected_by_output))
    mrs_checks = _verify_output_sources(out, expected_by_output, files, raw_files)
    if mihomo is not None and mrs_checks:
        with tempfile.TemporaryDirectory(prefix=".verify-mrs-", dir=str(out.parent)) as tmp:
            work = Path(tmp)
            for spec, file_path, rows in mrs_checks:
                _verify_mrs_decoded(spec, rows, mihomo, work, file_path)


_EXPECTED_META_KEYS = frozenset(
    {
        "bytes",
        "rule_count",
        "license",
        "upstream_path",
        "behavior",
        "format",
        "sha256",
    }
)


def _is_commit_sha(value: object) -> bool:
    """Return whether value is a lowercase 40-char git commit SHA."""
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{40}", value))


def _load_manifest(out: Path) -> dict:
    """Load and validate the top-level manifest.json in out."""
    if not out.is_dir():
        raise ValidationError(f"output directory not found: {out}")
    manifest_path = out / "manifest.json"
    if not manifest_path.is_file():
        raise ValidationError(f"missing manifest.json in {out}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"invalid manifest.json: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != SCHEMA_VERSION:
        raise ValidationError("manifest.json: unsupported or missing schema_version")
    return manifest


def _validate_manifest_identity(manifest: dict) -> None:
    if manifest.get("upstream_repo") != UPSTREAM_REPO:
        raise ValidationError("manifest.json: incorrect upstream_repo")
    if manifest.get("builder_sha256") != _sha256_hex(Path(__file__).resolve().read_bytes()):
        raise ValidationError("manifest.json: verify using the matching builder revision")


def _validate_manifest_commit(manifest: dict, upstream_commit: str | None) -> str | None:
    commit = manifest.get("upstream_commit", "")
    if commit is not None and not _is_commit_sha(commit):
        raise ValidationError("manifest.json: missing or invalid upstream_commit")
    normalized_commit = None if upstream_commit == "" else upstream_commit
    if normalized_commit is None:
        return commit
    if not _is_commit_sha(normalized_commit):
        raise ValidationError(f"invalid upstream_commit {normalized_commit!r}")
    if commit != normalized_commit:
        raise ValidationError(
            f"manifest.json: upstream_commit mismatch (expected {normalized_commit!r}, got {commit!r})"
        )
    return normalized_commit


def _validate_manifest_provenance(
    manifest: dict,
    upstream_commit: str | None,
) -> str | None:
    """Validate repo, builder, commit, and mihomo version fields; return target commit."""
    _validate_manifest_identity(manifest)
    target_commit = _validate_manifest_commit(manifest, upstream_commit)
    version = manifest.get("mihomo_version")
    if not isinstance(version, str) or not version.strip():
        raise ValidationError("manifest.json: missing or invalid mihomo_version")
    return target_commit


def _validate_manifest_tables(manifest: dict) -> tuple[dict[str, str], dict[str, dict]]:
    """Validate skipped_deprecated, sha256, and files tables in manifest."""
    skipped_deprecated = manifest.get("skipped_deprecated")
    if not isinstance(skipped_deprecated, list) or not all(
        isinstance(item, str) for item in skipped_deprecated
    ):
        raise ValidationError("manifest.json: missing or invalid skipped_deprecated")
    sha_map = manifest.get("sha256")
    files = manifest.get("files")
    if not isinstance(sha_map, dict) or not isinstance(files, dict):
        raise ValidationError("manifest.json: missing sha256 or files table")
    if set(sha_map) != set(files):
        raise ValidationError("manifest.json: sha256 and files keys do not match")
    if not files:
        raise ValidationError("manifest.json: no files listed")
    return sha_map, files


def _resolve_source_tuple(
    source_dir: Path | str | None,
    target_commit: str | None,
    preloaded_source: tuple[
        bool,
        dict[str, bytes],
        dict[str, ParsedRuleFile],
        list[str],
    ]
    | None,
) -> tuple[bool, dict[str, bytes], dict[str, ParsedRuleFile], list[str]] | None:
    """Return preloaded source data or load and validate source_dir if provided."""
    if preloaded_source is not None or source_dir is None:
        return preloaded_source
    is_git, _, raw_files, parsed_files, src_skipped, _ = _load_and_validate_source(
        Path(source_dir), upstream_commit=target_commit
    )
    return (is_git, raw_files, parsed_files, src_skipped)


def _expected_counts(paths) -> dict[str, int]:
    return {
        "mihomo_mrs": sum(1 for path in paths if path.endswith(".mrs")),
        "mihomo_txt": sum(
            1
            for path in paths
            if path.startswith("mihomo/") and path.endswith(".txt")
        ),
        "sr_conf": sum(1 for path in paths if path.startswith("sr/")),
        "total": len(paths),
    }


def _verify_manifest_counts(
    manifest: dict,
    expected_paths: set[str],
    *,
    enforce_minimums: bool,
) -> None:
    """Validate manifest counts against listed files and minimum thresholds."""
    expected_counts = _expected_counts(expected_paths)
    if manifest.get("counts") != expected_counts:
        raise ValidationError(
            f"manifest.json: counts mismatch (expected {expected_counts}, "
            f"got {manifest.get('counts')!r})"
        )
    if enforce_minimums:
        _validate_count_minimums(
            expected_counts["mihomo_mrs"],
            expected_counts["mihomo_txt"],
            expected_counts["sr_conf"],
        )
        _require_mrs_paths(expected_paths)


def _validate_published_path(path: str) -> None:
    pure_path = PurePosixPath(path)
    if (
        pure_path.is_absolute()
        or ".." in pure_path.parts
        or not path.startswith(("mihomo/", "sr/"))
    ):
        raise ValidationError(f"manifest.json: invalid published path {path!r}")


def _validate_meta_shape(path: str, meta: object, expected_sha: str) -> None:
    if not isinstance(meta, dict) or set(meta) != _EXPECTED_META_KEYS:
        raise ValidationError(f"manifest.json: malformed metadata for {path}")
    if meta["sha256"] != expected_sha:
        raise ValidationError(f"manifest.json: conflicting sha256 for {path}")


def _validate_spec_metadata(path: str, meta: dict, spec: RuleFileSpec) -> None:
    if spec.output_path != path:
        raise ValidationError(f"manifest.json: inconsistent metadata for {path}")
    if spec.behavior != meta["behavior"]:
        raise ValidationError(f"manifest.json: inconsistent metadata for {path}")
    if spec.format != meta["format"]:
        raise ValidationError(f"manifest.json: inconsistent metadata for {path}")
    minimum = 0 if spec.upstream_path in KNOWN_EMPTY_TEXT else 1
    if type(meta["rule_count"]) is not int or meta["rule_count"] < minimum:
        raise ValidationError(f"manifest.json: inconsistent metadata for {path}")


def _verify_file_metadata(path: str, meta: object, expected_sha: str) -> RuleFileSpec:
    """Validate a single file entry in manifest.json and return its RuleFileSpec."""
    _validate_published_path(path)
    _validate_meta_shape(path, meta, expected_sha)
    spec = spec_for_upstream_path(meta["upstream_path"])
    _validate_spec_metadata(path, meta, spec)
    if meta["license"] not in ("AGPL-3.0", "CC BY-SA 2.0"):
        raise ValidationError(f"manifest.json: invalid license for {path}")
    return spec


def _verify_file_contents(
    out: Path,
    path: str,
    spec: RuleFileSpec,
    meta: dict,
) -> None:
    """Validate existence, magic bytes, byte length, and sha256 of a published file."""
    file_path = out / path
    if not file_path.is_file():
        raise ValidationError(f"missing output file: {path}")
    data = file_path.read_bytes()
    if spec.format == "mrs" and not data.startswith(b"\x28\xb5\x2f\xfd"):
        raise ValidationError(f"{path}: invalid mrs zstd magic")
    if len(data) != meta["bytes"]:
        raise ValidationError(
            f"{path}: byte size mismatch (manifest {meta['bytes']}, actual {len(data)})"
        )
    if spec.upstream_path in KNOWN_EMPTY_TEXT:
        parsed = parse_and_validate_file(data, upstream_path=spec.upstream_path)
        if parsed.deprecated or parsed.rule_count != meta["rule_count"]:
            raise ValidationError(f"{path}: inconsistent rule count")
    actual_sha = _sha256_hex(data)
    if actual_sha != meta["sha256"]:
        raise ValidationError(
            f"{path}: sha256 mismatch (manifest {meta['sha256']}, actual {actual_sha})"
        )


def _verify_output_layout(
    out: Path,
    manifest: dict,
    expected_paths: set[str],
) -> None:
    """Validate required root files and ensure no unexpected files exist in out."""
    for required in ("index.html", ".nojekyll"):
        if not (out / required).is_file():
            raise ValidationError(f"missing required file: {required}")
    if (out / "index.html").read_bytes() != _render_index(manifest).encode("utf-8"):
        raise ValidationError("index.html differs from manifest")
    if (out / ".nojekyll").read_bytes() != b"":
        raise ValidationError(".nojekyll must be empty")
    allowed = expected_paths | {"manifest.json", "index.html", ".nojekyll", "LICENSE", "NOTICE"}
    found = {path.relative_to(out).as_posix() for path in out.rglob("*") if path.is_file()}
    extra = sorted(found - allowed)
    if extra:
        raise ValidationError(f"unexpected extra files in output: {', '.join(extra)}")


def _verify_dir_impl(
    out_dir: Path | str,
    *,
    source_dir: Path | str | None = None,
    upstream_commit: str | None = None,
    mihomo: str | None = None,
    preloaded_source: tuple[
        bool,
        dict[str, bytes],
        dict[str, ParsedRuleFile],
        list[str],
    ]
    | None = None,
) -> dict:
    out = Path(out_dir)
    manifest = _load_manifest(out)
    target_commit = _validate_manifest_provenance(manifest, upstream_commit)
    sha_map, files = _validate_manifest_tables(manifest)
    expected_paths = set(files)

    source_tuple = _resolve_source_tuple(source_dir, target_commit, preloaded_source)
    enforce_minimums = True if source_tuple is None else (not source_tuple[0])
    _verify_manifest_counts(manifest, expected_paths, enforce_minimums=enforce_minimums)

    for path in sorted(expected_paths):
        spec = _verify_file_metadata(path, files[path], sha_map[path])
        _verify_file_contents(out, path, spec, files[path])

    _verify_output_layout(out, manifest, expected_paths)

    if source_tuple is not None:
        _, raw_files, parsed_files, src_skipped = source_tuple
        verify_mihomo = (
            None
            if preloaded_source is not None
            else (mihomo if mihomo is not None else shutil.which("mihomo"))
        )
        _verify_against_source(
            out,
            manifest,
            files,
            parsed_files,
            raw_files,
            src_skipped,
            mihomo=verify_mihomo,
        )
    return manifest


def verify_dir(
    out_dir: Path | str,
    source_dir: Path | str | None = None,
    *,
    upstream_commit: str | None = None,
    mihomo: str | None = None,
) -> dict:
    return _verify_dir_impl(
        out_dir,
        source_dir=source_dir,
        upstream_commit=upstream_commit,
        mihomo=mihomo,
    )


def _compile_or_copy_outputs(
    stage: Path,
    work: Path,
    source_files: list[tuple[str, Path]],
    parsed_files: dict[str, ParsedRuleFile],
    raw_files: dict[str, bytes],
    mihomo: str,
) -> None:
    for upstream_path, _ in source_files:
        parsed = parsed_files[upstream_path]
        if parsed.deprecated:
            continue
        spec = parsed.spec
        output_path = stage / spec.output_path
        if spec.format == "mrs":
            _compile_mrs(
                spec,
                raw_files[upstream_path],
                parsed.rows,
                mihomo,
                work,
                output_path,
            )
        else:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_bytes(raw_files[upstream_path])


def _write_stage_outputs(
    stage: Path,
    source_files: list[tuple[str, Path]],
    parsed_files: dict[str, ParsedRuleFile],
    raw_files: dict[str, bytes],
    mihomo: str,
) -> str:
    work = stage / "_work"
    work.mkdir()
    mihomo_version = _mihomo_version(mihomo)
    _compile_or_copy_outputs(
        stage, work, source_files, parsed_files, raw_files, mihomo
    )
    shutil.rmtree(work)
    return mihomo_version


def _collect_manifest_files(
    stage: Path,
    source_files: list[tuple[str, Path]],
    parsed_files: dict[str, ParsedRuleFile],
) -> tuple[dict[str, str], dict[str, dict]]:
    sha_map: dict[str, str] = {}
    files_manifest: dict[str, dict] = {}
    for upstream_path, _ in source_files:
        parsed = parsed_files[upstream_path]
        if parsed.deprecated:
            continue
        spec = parsed.spec
        data = (stage / spec.output_path).read_bytes()
        digest = _sha256_hex(data)
        sha_map[spec.output_path] = digest
        files_manifest[spec.output_path] = {
            "bytes": len(data),
            "rule_count": parsed.rule_count,
            "license": parsed.license,
            "upstream_path": upstream_path,
            "behavior": spec.behavior,
            "format": spec.format,
            "sha256": digest,
        }
    return sha_map, files_manifest


def _write_manifest(stage: Path, manifest: dict) -> None:
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (stage / "manifest.json").write_bytes(manifest_bytes)
    (stage / "index.html").write_text(_render_index(manifest), encoding="utf-8")
    (stage / ".nojekyll").write_bytes(b"")


def _populate_stage(
    stage: Path,
    is_git: bool,
    source_files: list[tuple[str, Path]],
    parsed_files: dict[str, ParsedRuleFile],
    raw_files: dict[str, bytes],
    skipped_deprecated: list[str],
    mihomo: str,
    upstream_commit: str | None,
) -> dict:
    mihomo_version = _write_stage_outputs(
        stage, source_files, parsed_files, raw_files, mihomo
    )
    sha_map, files_manifest = _collect_manifest_files(
        stage, source_files, parsed_files
    )
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_commit": upstream_commit,
        "builder_sha256": _sha256_hex(Path(__file__).resolve().read_bytes()),
        "mihomo_version": mihomo_version,
        "counts": _expected_counts(files_manifest),
        "skipped_deprecated": sorted(skipped_deprecated),
        "sha256": sha_map,
        "files": files_manifest,
    }
    _write_manifest(stage, manifest)
    _verify_dir_impl(
        stage,
        upstream_commit=upstream_commit,
        preloaded_source=(is_git, raw_files, parsed_files, skipped_deprecated),
    )
    return manifest


def _prepare_stage(out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=f".{out.name}.staging-", dir=str(out.parent)))


def _backup_output(out: Path) -> Path | None:
    if not out.exists():
        return None
    backup = out.parent / f".{out.name}.backup-{uuid.uuid4().hex}"
    out.rename(backup)
    return backup


def _restore_backup(out: Path, backup: Path | None) -> None:
    if backup is not None and backup.exists():
        backup.rename(out)


def _install_stage(stage: Path, out: Path, backup: Path | None) -> None:
    try:
        stage.rename(out)
    except Exception:
        _restore_backup(out, backup)
        raise
    if backup is not None and backup.exists():
        shutil.rmtree(backup)


def _cleanup_failed_build(
    stage: Path, out: Path, backup: Path | None
) -> None:
    if stage.exists():
        shutil.rmtree(stage, ignore_errors=True)
    if backup is not None and backup.exists() and out.exists():
        shutil.rmtree(backup, ignore_errors=True)


def build_rules(
    *,
    out_dir: Path | str,
    source_dir: Path | str,
    mihomo: str = "mihomo",
    upstream_commit: str | None = None,
) -> dict:
    if upstream_commit == "":
        upstream_commit = None
    source = Path(source_dir)
    if upstream_commit is None and _is_git_repo(source):
        upstream_commit = _resolve_git_commit(source, None)
    is_git, source_files, raw_files, parsed_files, skipped_deprecated, _ = (
        _load_and_validate_source(source, upstream_commit=upstream_commit)
    )
    out = Path(out_dir).resolve()
    if out.exists() and not out.is_dir():
        raise ValidationError(f"output path exists and is not a directory: {out}")
    stage = _prepare_stage(out)
    backup: Path | None = None
    try:
        manifest = _populate_stage(
            stage,
            is_git,
            source_files,
            parsed_files,
            raw_files,
            skipped_deprecated,
            mihomo,
            upstream_commit,
        )
        backup = _backup_output(out)
        _install_stage(stage, out, backup)
        return manifest
    finally:
        _cleanup_failed_build(stage, out, backup)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="build_rules.py")
    subparsers = parser.add_subparsers(dest="command", required=True)
    build_parser = subparsers.add_parser("build")
    build_parser.add_argument("--source-dir", required=True)
    build_parser.add_argument("--mihomo", default="mihomo")
    build_parser.add_argument("--out-dir", required=True)
    build_parser.add_argument("--upstream-commit", default=None)
    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--out-dir", required=True)
    verify_parser.add_argument("--source-dir", default=None)
    verify_parser.add_argument("--upstream-commit", default=None)
    verify_parser.add_argument("--mihomo", default=None)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            manifest = build_rules(
                source_dir=args.source_dir,
                mihomo=args.mihomo,
                out_dir=args.out_dir,
                upstream_commit=args.upstream_commit,
            )
            print(
                f"Built {manifest['counts']['total']} rule files into "
                f"{Path(args.out_dir).resolve()}"
            )
        else:
            manifest = verify_dir(
                args.out_dir,
                source_dir=args.source_dir,
                upstream_commit=args.upstream_commit,
                mihomo=args.mihomo,
            )
            print(
                f"Verified {manifest['counts']['total']} rule files in "
                f"{Path(args.out_dir).resolve()} (upstream {manifest['upstream_commit']})"
            )
    except (ValidationError, OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
