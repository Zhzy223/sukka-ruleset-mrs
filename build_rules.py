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
MIN_MIHOMO_MRS = 12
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


def spec_for_upstream_path(upstream_path: str) -> RuleFileSpec:
    parts = PurePosixPath(upstream_path).parts
    if len(parts) != 3:
        raise ValidationError(f"{upstream_path}: unexpected upstream path")
    side, layer, filename = parts
    if side not in SIDES:
        raise ValidationError(f"{upstream_path}: unsupported upstream side {side!r}")
    if layer not in LAYERS:
        raise ValidationError(f"{upstream_path}: unsupported upstream layer {layer!r}")
    extension = ".txt" if side == "Clash" else ".conf"
    if not filename.endswith(extension):
        raise ValidationError(f"{upstream_path}: expected a {extension} file")
    stem = filename.removesuffix(extension)
    if not stem:
        raise ValidationError(f"{upstream_path}: empty rule set name")
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*",stem):
        raise ValidationError(f"{upstream_path}: unsafe rule set name")
    if side == "Clash":
        if layer == "domainset":
            return RuleFileSpec(
                upstream_path=upstream_path,
                side=side,
                layer=layer,
                stem=stem,
                output_path=f"mihomo/domainset/{stem}.mrs",
                behavior="domain",
                format="mrs",
                validation_kind="clash-domain",
            )
        if layer == "ip" and stem == "china_ip":
            return RuleFileSpec(
                upstream_path=upstream_path,
                side=side,
                layer=layer,
                stem=stem,
                output_path=f"mihomo/ip/{stem}.mrs",
                behavior="ipcidr",
                format="mrs",
                validation_kind="clash-ipv4-cidr",
            )
        if layer == "ip" and stem == "china_ip_ipv6":
            return RuleFileSpec(
                upstream_path=upstream_path,
                side=side,
                layer=layer,
                stem=stem,
                output_path=f"mihomo/ip/{stem}.mrs",
                behavior="ipcidr",
                format="mrs",
                validation_kind="clash-ipv6-cidr",
            )
        if layer in ("non_ip", "ip"):
            return RuleFileSpec(
                upstream_path=upstream_path,
                side=side,
                layer=layer,
                stem=stem,
                output_path=f"mihomo/{layer}/{stem}.txt",
                behavior="classical",
                format="text",
                validation_kind="clash-rules",
            )
        raise ValidationError(f"{upstream_path}: unsupported Clash layer {layer!r}")
    behavior = "domain-set" if layer == "domainset" else "rule-set"
    validation_kind = "list-domainset" if layer == "domainset" else "sr-rules"
    return RuleFileSpec(
        upstream_path=upstream_path,
        side=side,
        layer=layer,
        stem=stem,
        output_path=f"sr/{layer}/{stem}.conf",
        behavior=behavior,
        format="conf",
        validation_kind=validation_kind,
    )


def validate_domain(value: str, *, label: str, allow_wildcard: bool = False) -> None:
    if not value:
        raise ValidationError(f"{label}: empty domain")
    if len(value) > 253:
        raise ValidationError(
            f"{label}: domain exceeds 253 characters ({len(value)}): {value[:64]}..."
        )
    pattern = WILDCARD_LABEL_RE if allow_wildcard else DOMAIN_LABEL_RE
    for part in value.split("."):
        if not part or len(part) > 63 or not pattern.fullmatch(part):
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
    rule_type: str, parts: list[str], label: str, *, require_value: bool = False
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
    _validate_no_resolve_flag(
        rule_type, parts, label, require_value=rule_type == "GEOIP"
    )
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
    allowed_types = (
        CLASH_RULE_TYPES if spec.validation_kind == "clash-rules" else SR_RULE_TYPES
    )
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
    else:
        raise ValidationError(f"{label}: disallowed or unknown rule type {rule_type!r}")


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


def parse_and_validate_file(raw: bytes, *, upstream_path: str) -> ParsedRuleFile:
    spec = spec_for_upstream_path(upstream_path)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"{upstream_path}: invalid UTF-8: {exc}") from exc
    lines = text.splitlines()
    if not lines:
        raise ValidationError(f"{upstream_path}: empty file")

    if any(line.strip() == DEPRECATED_TITLE for line in lines[:4]):
        all_rows = [
            line
            for line in lines
            if line.strip() and not line.strip().startswith("#")
        ]
        if not all_rows:
            return ParsedRuleFile(spec=spec, deprecated=True, rows=(), license=None)

    if not any(line.strip().startswith(TITLE_PREFIX) for line in lines[:4]):
        raise ValidationError(
            f"{upstream_path}: missing title line ({TITLE_PREFIX}...) in first 4 lines"
        )
    if not EOF_LINE_RE.fullmatch(lines[-1]):
        raise ValidationError(f"{upstream_path}: last line is not an EOF marker")

    license_matches = []
    for line in lines[:10]:
        match = LICENSE_LINE_RE.fullmatch(line.strip())
        if match:
            license_matches.append(match.group(1).strip())
    if len(license_matches) != 1:
        raise ValidationError(
            f"{upstream_path}: expected exactly one # License header in first 10 lines"
        )
    license_raw = license_matches[0]
    if license_raw not in LICENSE_IDS:
        raise ValidationError(f"{upstream_path}: unknown license {license_raw!r}")
    license_id = LICENSE_IDS[license_raw]

    size_matches = []
    for line in lines[:10]:
        match = SIZE_LINE_RE.fullmatch(line.strip())
        if match:
            size_matches.append(int(match.group(1)))
    if len(size_matches) != 1:
        raise ValidationError(
            f"{upstream_path}: expected exactly one valid # Size header in first 10 lines"
        )
    size_header = size_matches[0]

    bars = [index for index, line in enumerate(lines) if HEADER_BAR_RE.fullmatch(line.strip())]
    if len(bars) < 2:
        raise ValidationError(f"{upstream_path}: missing header bars")
    header_end = bars[1]
    if any(line.strip() and not line.lstrip().startswith("#") for line in lines[:header_end]):
        raise ValidationError(f"{upstream_path}: non-comment in header")
    if header_end >= len(lines) - 1:
        raise ValidationError(f"{upstream_path}: no rule rows")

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
    if size_header < len(rows):
        raise ValidationError(
            f"{upstream_path}: # Size {size_header} is smaller than rule count {len(rows)}"
        )
    if size_header > body_count:
        raise ValidationError(
            f"{upstream_path}: # Size {size_header} exceeds body line count {body_count}"
        )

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
    discovered.sort(key=lambda item: item[0])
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
    if upstream_commit is not None:
        if not isinstance(upstream_commit, str) or not re.fullmatch(
            r"[0-9a-f]{40}", upstream_commit
        ):
            raise ValidationError(f"invalid upstream_commit {upstream_commit!r}")
        ref = upstream_commit
    else:
        ref = "HEAD"
    resolved = (
        _run_git(
            root,
            ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
        )
        .decode("utf-8", errors="replace")
        .strip()
    )
    if not re.fullmatch(r"[0-9a-f]{40}", resolved):
        raise ValidationError(f"{root}: resolved invalid commit {resolved!r}")
    if upstream_commit is not None and resolved != upstream_commit:
        raise ValidationError(
            f"{root}: commit {upstream_commit} resolved to {resolved}"
        )
    return resolved


def _git_blob_sha(data: bytes, *, hex_len: int) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    if hex_len == 40:
        return hashlib.sha1(header + data).hexdigest()
    if hex_len == 64:
        return hashlib.sha256(header + data).hexdigest()
    raise ValidationError(f"unsupported git object hash length: {hex_len}")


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
        for dirpath, dirnames, _ in os.walk(side_dir, followlinks=False):
            current = Path(dirpath)
            for dirname in dirnames:
                entry = current / dirname
                if entry.is_symlink():
                    rel = entry.relative_to(root).as_posix()
                    raise ValidationError(
                        f"{rel}: symlink is not allowed in git upstream"
                    )
            for entry in current.iterdir():
                if entry.is_dir():
                    continue
                rel = entry.relative_to(root).as_posix()
                if entry.is_symlink():
                    raise ValidationError(
                        f"{rel}: symlink is not allowed in git upstream"
                    )
                if not entry.is_file():
                    raise ValidationError(
                        f"{rel}: non-regular file is not allowed in git upstream"
                    )
                disk_paths.add(rel)
    return disk_paths


def _verify_git_working_copy(root: Path, upstream_commit: str | None) -> dict[str,bytes]:
    resolved_commit = _resolve_git_commit(root, upstream_commit)
    raw_tree = _run_git(
        root,
        ["ls-tree", "-r", "-z", resolved_commit, "--", *SIDES],
    )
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

    disk_paths = _collect_side_files(root)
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

    snapshot = {}
    for rel_path, expected_sha in sorted(tree_entries.items()):
        data = (root / rel_path).read_bytes()
        actual_sha = _git_blob_sha(data, hex_len=len(expected_sha))
        if actual_sha != expected_sha:
            raise ValidationError(
                f"{rel_path}: working copy content differs from commit {resolved_commit}"
            )
        if rel_path.endswith((".txt",".conf")):
            spec_for_upstream_path(rel_path)
            snapshot[rel_path]=data
    return snapshot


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
    if is_git:
        snapshot = _verify_git_working_copy(root, upstream_commit)
    elif upstream_commit is not None and (
        not isinstance(upstream_commit, str)
        or not re.fullmatch(r"[0-9a-f]{40}", upstream_commit)
    ):
        raise ValidationError(f"invalid upstream_commit {upstream_commit!r}")

    source_files = ([(name,root/name) for name in snapshot] if is_git
                    else discover_upstream_files(root))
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
    if not active_specs:
        raise ValidationError(f"no active rule files found in {root}")
    if not is_git:
        validate_minimum_counts(active_specs)
    return is_git, source_files, raw_files, parsed_files, skipped_deprecated, active_specs


def validate_minimum_counts(specs: list[RuleFileSpec]) -> None:
    mrs_count = sum(1 for spec in specs if spec.format == "mrs")
    txt_count = sum(1 for spec in specs if spec.format == "text")
    sr_count = sum(1 for spec in specs if spec.format == "conf")
    _validate_count_minimums(mrs_count, txt_count, sr_count)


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
    txt_paths = sorted(
        path for path in files_meta if path.startswith("mihomo/") and path.endswith(".txt")
    )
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
    if manifest.get("skipped_deprecated") != sorted(skipped_deprecated):
        raise ValidationError(
            "manifest.json: skipped_deprecated does not match upstream source"
        )
    expected_by_output = {
        parsed.spec.output_path: parsed
        for parsed in parsed_files.values()
        if not parsed.deprecated
    }
    actual_paths = set(files)
    expected_paths = set(expected_by_output)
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

    mrs_checks: list[tuple[RuleFileSpec, Path, tuple[str, ...]]] = []
    for output_path, parsed in sorted(expected_by_output.items()):
        meta = files[output_path]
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
        file_path = out / output_path
        if spec.format == "mrs":
            mrs_checks.append((spec, file_path, parsed.rows))
        elif file_path.read_bytes() != raw_files[spec.upstream_path]:
            raise ValidationError(
                f"{output_path}: content differs from upstream {spec.upstream_path}"
            )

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


def _validate_manifest_provenance(
    manifest: dict,
    upstream_commit: str | None,
) -> str | None:
    """Validate repo, builder, commit, and mihomo version fields; return target commit."""
    if manifest.get("upstream_repo") != UPSTREAM_REPO:
        raise ValidationError("manifest.json: incorrect upstream_repo")
    if manifest.get("builder_sha256") != _sha256_hex(Path(__file__).resolve().read_bytes()):
        raise ValidationError("manifest.json: verify using the matching builder revision")
    commit = manifest.get("upstream_commit", "")
    if commit is not None and not _is_commit_sha(commit):
        raise ValidationError("manifest.json: missing or invalid upstream_commit")
    normalized_commit = None if upstream_commit == "" else upstream_commit
    if normalized_commit is not None:
        if not _is_commit_sha(normalized_commit):
            raise ValidationError(f"invalid upstream_commit {normalized_commit!r}")
        if commit != normalized_commit:
            raise ValidationError(
                f"manifest.json: upstream_commit mismatch (expected {normalized_commit!r}, got {commit!r})"
            )
    version = manifest.get("mihomo_version")
    if not isinstance(version, str) or not version.strip():
        raise ValidationError("manifest.json: missing or invalid mihomo_version")
    return normalized_commit if normalized_commit is not None else commit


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


def _verify_manifest_counts(
    manifest: dict,
    expected_paths: set[str],
    *,
    enforce_minimums: bool,
) -> None:
    """Validate manifest counts against listed files and minimum thresholds."""
    mrs_count = sum(1 for path in expected_paths if path.endswith(".mrs"))
    txt_count = sum(
        1 for path in expected_paths if path.startswith("mihomo/") and path.endswith(".txt")
    )
    conf_count = sum(1 for path in expected_paths if path.startswith("sr/"))
    expected_counts = {
        "mihomo_mrs": mrs_count,
        "mihomo_txt": txt_count,
        "sr_conf": conf_count,
        "total": len(expected_paths),
    }
    if manifest.get("counts") != expected_counts:
        raise ValidationError(
            f"manifest.json: counts mismatch (expected {expected_counts}, "
            f"got {manifest.get('counts')!r})"
        )
    if enforce_minimums:
        _validate_count_minimums(mrs_count, txt_count, conf_count)


def _verify_file_metadata(path: str, meta: object, expected_sha: str) -> RuleFileSpec:
    """Validate a single file entry in manifest.json and return its RuleFileSpec."""
    pure_path = PurePosixPath(path)
    if (
        pure_path.is_absolute()
        or ".." in pure_path.parts
        or not path.startswith(("mihomo/", "sr/"))
    ):
        raise ValidationError(f"manifest.json: invalid published path {path!r}")
    if not isinstance(meta, dict) or set(meta) != _EXPECTED_META_KEYS:
        raise ValidationError(f"manifest.json: malformed metadata for {path}")
    if meta["sha256"] != expected_sha:
        raise ValidationError(f"manifest.json: conflicting sha256 for {path}")
    spec = spec_for_upstream_path(meta["upstream_path"])
    if (
        spec.output_path != path
        or spec.behavior != meta["behavior"]
        or spec.format != meta["format"]
        or type(meta["rule_count"]) is not int
        or meta["rule_count"] <= 0
    ):
        raise ValidationError(f"manifest.json: inconsistent metadata for {path}")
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
    work = stage / "_work"
    work.mkdir()
    mihomo_version = _mihomo_version(mihomo)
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
    shutil.rmtree(work)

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
    counts = {
        "mihomo_mrs": sum(1 for path in files_manifest if path.endswith(".mrs")),
        "mihomo_txt": sum(
            1 for path in files_manifest if path.startswith("mihomo/") and path.endswith(".txt")
        ),
        "sr_conf": sum(1 for path in files_manifest if path.startswith("sr/")),
        "total": len(files_manifest),
    }
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_commit": upstream_commit,
        "builder_sha256": _sha256_hex(Path(__file__).resolve().read_bytes()),
        "mihomo_version": mihomo_version,
        "counts": counts,
        "skipped_deprecated": sorted(skipped_deprecated),
        "sha256": sha_map,
        "files": files_manifest,
    }
    manifest_bytes = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    (stage / "manifest.json").write_bytes(manifest_bytes)
    (stage / "index.html").write_text(_render_index(manifest), encoding="utf-8")
    (stage / ".nojekyll").write_bytes(b"")
    _verify_dir_impl(
        stage,
        upstream_commit=upstream_commit,
        preloaded_source=(is_git, raw_files, parsed_files, skipped_deprecated),
    )
    return manifest


def build_rules(
    *,
    out_dir: Path | str,
    source_dir: Path | str,
    mihomo: str = "mihomo",
    upstream_commit: str | None = None,
) -> dict:
    if upstream_commit == "":
        upstream_commit = None
    if upstream_commit is None and _is_git_repo(Path(source_dir)):
        upstream_commit = _resolve_git_commit(Path(source_dir), None)
    is_git, source_files, raw_files, parsed_files, skipped_deprecated, _ = (
        _load_and_validate_source(
            Path(source_dir), upstream_commit=upstream_commit
        )
    )

    out = Path(out_dir).resolve()
    if out.exists() and not out.is_dir():
        raise ValidationError(f"output path exists and is not a directory: {out}")
    out.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{out.name}.staging-", dir=str(out.parent)))
    moved = False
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
