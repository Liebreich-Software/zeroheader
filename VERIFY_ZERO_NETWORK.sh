#!/usr/bin/env bash
set -euo pipefail

# Offline Zero-Network Audit Gate for ZeroHeader MV3 extension archives or directories.
# Exits 0 ONLY when zero outbound network APIs, zero eval/inline handlers, zero install-time
# host_permissions, and strict CSP connect-src 'none' are verified.

TARGET="${1:-}"
if [[ -z "${TARGET}" || ! -e "${TARGET}" ]]; then
  echo "Usage: $0 <path-to-zeroheader.zip-or-unpacked-dir>" >&2
  exit 2
fi

WORKDIR=""
cleanup() {
  if [[ -n "${WORKDIR}" && -d "${WORKDIR}" ]]; then
    rm -rf "${WORKDIR}"
  fi
}
trap cleanup EXIT

SCAN_DIR="${TARGET}"
if [[ -f "${TARGET}" ]]; then
  WORKDIR="$(mktemp -d)"
  python3 - "$TARGET" "$WORKDIR" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "r") as zf:
    zf.extractall(sys.argv[2])
PY
  SCAN_DIR="${WORKDIR}"
fi

python3 - "${SCAN_DIR}" <<'PY'
import json, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
manifest_path = root / "manifest.json"
if not manifest_path.is_file():
    raise SystemExit("FAIL: manifest.json missing")
m = json.loads(manifest_path.read_text(encoding="utf-8"))

errors = []
if m.get("manifest_version") != 3:
    errors.append(f"Expected manifest_version=3, got {m.get('manifest_version')}")
if m.get("host_permissions"):
    errors.append(f"Install-time host_permissions must be empty, got {m.get('host_permissions')}")
csp = ((m.get("content_security_policy") or {}).get("extension_pages") or "")
if "connect-src 'none'" not in csp:
    errors.append(f"CSP missing connect-src 'none': {csp!r}")
if "script-src 'self'" not in csp:
    errors.append(f"CSP missing script-src 'self': {csp!r}")

banned_js = [
    ("fetch_call", r"\bfetch\s*\("),
    ("xmlhttprequest", r"\bXMLHttpRequest\b"),
    ("websocket", r"\bWebSocket\b"),
    ("eventsource", r"\bEventSource\b"),
    ("sendbeacon", r"\bsendBeacon\b"),
    ("importscripts", r"\bimportScripts\b"),
    ("eval_call", r"\beval\s*\("),
    ("new_function", r"\bnew\s+Function\b"),
    ("innerhtml", r"\binnerHTML\b"),
    ("outerhtml", r"\bouterHTML\b"),
    ("document_write", r"\bdocument\.write\b"),
]
for p in sorted(root.rglob("*.js")):
    txt = p.read_text(encoding="utf-8")
    for label, pat in banned_js:
        if re.search(pat, txt):
            errors.append(f"{p.relative_to(root)}: forbidden token '{label}'")

for p in sorted(root.rglob("*.html")):
    txt = p.read_text(encoding="utf-8")
    if re.search(r"\bon[a-z]+\s*=", txt, re.I):
        errors.append(f"{p.relative_to(root)}: inline event handler detected")
    if re.search(r"\bstyle\s*=", txt, re.I):
        errors.append(f"{p.relative_to(root)}: inline style attribute detected")
    if re.search(r"<script(?![^>]*\bsrc=)[^>]*>", txt, re.I):
        errors.append(f"{p.relative_to(root)}: inline <script> tag detected")

if errors:
    for e in errors:
        print("FAIL:", e)
    raise SystemExit(1)

print("PASS: Zero-Network MV3 Audit clean — 0 host_permissions, connect-src 'none', 0 outbound APIs, 0 unsafe DOM/eval.")
PY
