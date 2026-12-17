import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ATTEMPTS = 12
DELAY_SECONDS = 5
MAX_WORKERS = 8
USER_AGENT = "sukka-ruleset-mrs-smoke/1.0 (+https://github.com/Zhzy223/sukka-ruleset-mrs)"
METADATA_NAMES = ("LICENSE", "NOTICE", "index.html")


def inventory_changes(previous: dict, current: dict) -> list[str]:
    lines: list[str] = []
    for field in ("files", "skipped_deprecated"):
        before, after = set(previous[field]), set(current[field])
        for action, paths in (("added", after - before), ("removed", before - after)):
            lines.append(
                f"{field} {action} {len(paths)} {json.dumps(sorted(paths))}"
            )
    return lines


def summarize_inventory(previous_path: Path | str, current_path: Path | str) -> None:
    old = json.loads(Path(previous_path).read_text(encoding="utf-8"))
    new = json.loads(Path(current_path).read_text(encoding="utf-8"))
    for line in inventory_changes(old, new):
        print(line)


def file_metadata(directory: Path | str, names: tuple[str, ...] = METADATA_NAMES) -> dict[str, str]:
    root = Path(directory)
    return {
        name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names
    }


def fetch_file(base_url: str, path: str, *, timeout: int = 30) -> bytes:
    url = f"{base_url}/{path}"
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"{url} returned HTTP {response.status}")
        if response.geturl() != url:
            raise RuntimeError(f"unexpected redirect for {url}")
        return response.read()


def verify_file(base_url: str, path: str, expected_sha: str) -> None:
    data = fetch_file(base_url, path)
    actual_sha = hashlib.sha256(data).hexdigest()
    if actual_sha != expected_sha:
        raise RuntimeError(
            f"sha256 mismatch (expected {expected_sha}, got {actual_sha})"
        )


def verify_all(base_url: str, expected: dict[str, str]) -> None:
    errors: list[str] = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(verify_file, base_url, path, expected_sha): path
            for path, expected_sha in expected.items()
        }
        for future in as_completed(futures):
            path = futures[future]
            try:
                future.result()
            except Exception as exc:
                errors.append(f"{path}: {exc}")
    if errors:
        first_errors = "; ".join(sorted(errors)[:5])
        suffix = f" ... and {len(errors) - 5} more" if len(errors) > 5 else ""
        raise RuntimeError(first_errors + suffix)


def validate_hashes(expected, counts) -> None:
    if (
        not isinstance(expected, dict)
        or not expected
        or not isinstance(counts, dict)
        or type(counts.get("total")) is not int
        or counts["total"] != len(expected)
    ):
        raise RuntimeError("manifest.json sha256 table is empty or inconsistent with counts.total")
    for digest in expected.values():
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise RuntimeError("invalid digest in manifest.json sha256 table")


def parse_manifest(data: bytes, expected_sha: str) -> dict[str, str]:
    actual_sha = hashlib.sha256(data).hexdigest()
    if actual_sha != expected_sha:
        raise RuntimeError(
            f"manifest.json sha256 mismatch (expected {expected_sha}, got {actual_sha})"
        )
    manifest = json.loads(data.decode("utf-8"))
    if not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 2:
        raise RuntimeError("manifest.json schema_version is not 2")
    expected = manifest.get("sha256")
    validate_hashes(expected, manifest.get("counts"))
    return expected


def verify_attempt(
    base_url: str, expected_manifest_sha: str, metadata: dict[str, str]
) -> int:
    manifest_data = fetch_file(base_url, "manifest.json")
    expected = parse_manifest(manifest_data, expected_manifest_sha)
    verify_all(base_url, expected)
    verify_all(base_url, metadata)
    return len(expected)


def verify_live(
    base_url: str,
    expected_manifest_sha: str,
    metadata: dict[str, str],
    *,
    attempts: int = ATTEMPTS,
    delay: int = DELAY_SECONDS,
    sleep=time.sleep,
    stdout=None,
    stderr=None,
) -> int:
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    base = base_url.rstrip("/")
    for attempt in range(1, attempts + 1):
        try:
            count = verify_attempt(base, expected_manifest_sha, metadata)
            print(
                f"Live smoke check passed on attempt {attempt}: "
                f"manifest.json and {count} files match",
                file=stdout,
            )
            return attempt
        except Exception as exc:
            print(
                f"Live smoke check attempt {attempt}/{attempts} failed: {exc}",
                file=stderr,
            )
            if attempt == attempts:
                raise
            sleep(delay)
    raise RuntimeError("live smoke check did not run")


def run_live_from_env() -> int:
    return verify_live(
        os.environ["PAGE_URL"],
        os.environ["EXPECTED_MANIFEST_SHA"],
        json.loads(os.environ["METADATA"]),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="workflow_verify.py")
    subparsers = parser.add_subparsers(dest="command", required=True)
    summarize_parser = subparsers.add_parser("summarize")
    summarize_parser.add_argument("previous")
    summarize_parser.add_argument("current")
    metadata_parser = subparsers.add_parser("metadata")
    metadata_parser.add_argument("directory")
    subparsers.add_parser("verify-live")
    args = parser.parse_args(argv)
    if args.command == "summarize":
        summarize_inventory(args.previous, args.current)
    elif args.command == "metadata":
        print(json.dumps(file_metadata(args.directory)))
    else:
        run_live_from_env()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
