import hashlib
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote


def compare(base, root):
    def check(path):
        name = path.relative_to(root).as_posix()
        url = base.rstrip("/") + "/" + quote(name)
        request = urllib.request.Request(url, headers={"Cache-Control": "no-cache"})
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status != 200 or response.geturl() != url:
                raise ValueError(f"Unexpected response for {name}")
            data = response.read(path.stat().st_size + 1)
        if hashlib.sha256(data).digest() != hashlib.sha256(path.read_bytes()).digest():
            raise ValueError(f"SHA-256 mismatch for {name}")

    paths = sorted(p for p in root.rglob("*") if p.is_file() and p != root / ".nojekyll")
    if not all(root / name in paths for name in ("index.html", "manifest.json", "LICENSE", "NOTICE")):
        raise ValueError("Incomplete local site")
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(check, paths))
    print(f"Verified {len(paths)} live files against the fresh build")


if __name__ == "__main__":
    compare(sys.argv[1], Path(sys.argv[2]))
