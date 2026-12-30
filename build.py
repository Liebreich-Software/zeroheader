#!/usr/bin/env python3
"""Reproducible deterministic builder for public ZeroHeader MV3 Chrome & Edge packages."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EXT_DIR = ROOT / "extension"
DIST_DIR = ROOT / "dist"
VERSION = "1.0.0"
FIXED_ZIP_DT = (2026, 12, 30, 0, 0, 0)

EXT_FILES = [
    "background.js",
    "build-info.js",
    "icons/icon16.png",
    "icons/icon32.png",
    "icons/icon48.png",
    "icons/icon128.png",
    "lib/core.js",
    "managed_schema.json",
    "options.html",
    "options.js",
    "popup.html",
    "popup.js",
    "styles.css",
]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _source_tree_hash() -> str:
    h = hashlib.sha256()
    for rel in sorted(EXT_FILES):
        if rel == "build-info.js":
            continue
        p = EXT_DIR / rel
        if not p.is_file():
            raise FileNotFoundError(f"Missing extension asset: {p}")
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def _write_build_info(target: str, tree_sha: str) -> bytes:
    content = (
        "export const BUILD_INFO = {\n"
        f'  version: "{VERSION}",\n'
        f'  target: "{target}",\n'
        f'  sourceTreeSha256: "{tree_sha}",\n'
        "};\n"
    )
    return content.encode("utf-8")


def _add_det_file(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    zi = zipfile.ZipInfo(arcname, date_time=FIXED_ZIP_DT)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o100644 << 16
    zf.writestr(zi, data)


def build_extension_zip(target: str, out_path: Path, tree_sha: str) -> None:
    manifest_data = (EXT_DIR / f"manifest.{target}.json").read_bytes()
    json.loads(manifest_data.decode("utf-8"))
    with zipfile.ZipFile(out_path, "w") as zf:
        _add_det_file(zf, "manifest.json", manifest_data)
        for rel in sorted(EXT_FILES):
            data = _write_build_info(target, tree_sha) if rel == "build-info.js" else (EXT_DIR / rel).read_bytes()
            _add_det_file(zf, rel, data)


def main() -> int:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    tree_sha = _source_tree_hash()
    (EXT_DIR / "build-info.js").write_bytes(_write_build_info("chrome", tree_sha))
    chrome_zip = DIST_DIR / f"zeroheader-chrome-{VERSION}.zip"
    edge_zip = DIST_DIR / f"zeroheader-edge-{VERSION}.zip"
    build_extension_zip("chrome", chrome_zip, tree_sha)
    build_extension_zip("edge", edge_zip, tree_sha)

    verify_sh = ROOT / "VERIFY_ZERO_NETWORK.sh"
    os.chmod(verify_sh, 0o755)
    for zp in (chrome_zip, edge_zip):
        proc = subprocess.run([str(verify_sh), str(zp)], capture_output=True, text=True, check=False)
        print(f"[AUDIT {zp.name}] rc={proc.returncode} {proc.stdout.strip()} {proc.stderr.strip()}")
        if proc.returncode != 0:
            return 1

    sums = [f"{_sha256_bytes(p.read_bytes())}  {p.name}" for p in (chrome_zip, edge_zip)]
    (ROOT / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
    (DIST_DIR / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
    print("\n".join(sums))
    print(f"sourceTreeSha256={tree_sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
