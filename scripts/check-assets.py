"""Rebuild a copied console twice and check that no stale chunks are embedded."""

import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]


def run(work):
    web = work / "web"
    web.mkdir()
    for f in (
        "index.html",
        "package.json",
        "package-lock.json",
        "tsconfig.json",
        "vite.config.ts",
    ):
        shutil.copy2(root / "web" / f, web / f)
    shutil.copytree(root / "web/src", web / "src")
    (web / "node_modules").symlink_to(
        (root / "web/node_modules").resolve(), target_is_directory=True
    )
    out = work / "cmd/nexus/static"
    assets = out / "assets"
    assets.mkdir(parents=True)
    logo = out / "mark.svg"
    original = root / "cmd/nexus/static/mark.svg"
    shutil.copy2(original, logo)
    keep = assets / "manual.txt"
    keep.write_text("operator content")
    other = work / "unrelated"
    other.mkdir()
    marker = other / "index-xxxxxxxx.js"
    marker.write_text("unrelated")
    (assets / "linked").symlink_to(other, target_is_directory=True)

    def build():
        subprocess.run(
            ["npm", "run", "build"],
            cwd=web,
            check=True,
            timeout=120,
        )
        assert logo.read_bytes() == original.read_bytes()
        assert marker.read_text() == "unrelated"
        assert keep.read_text() == "operator content"
        chunks = set(assets.glob("*.js"))
        assert all(not f.name.startswith(("_", ".")) for f in chunks)
        entry = next(p for p in chunks if p.name.startswith("index-"))
        assert entry.name in (out / "index.html").read_text()
        return chunks

    first = build()
    with (web / "src/main.ts").open("a") as f:
        f.write("\ndocument.documentElement.lang='zh-CN'\n")
    second = build()
    assert len(first) == len(second) and first != second
    assert not any(p.exists() for p in first - second)
    print(
        "PASS two production builds:",
        len(second),
        "current chunks, preserved logo sha256",
        hashlib.sha256(logo.read_bytes()).hexdigest(),
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
