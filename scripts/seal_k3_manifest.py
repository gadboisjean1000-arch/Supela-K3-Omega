"""Génère ou vérifie le manifeste SHA-256 déterministe de Supela-K3-Omega (100 % stdlib, 0$ PMU)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Dict

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "MANIFEST_K3.sha256.json"

INCLUDED_SUFFIXES = {".rego", ".ps1", ".md", ".yml", ".json", ".cff", ".py"}
INCLUDED_FILENAMES = {"Dockerfile", "Makefile"}
EXCLUDED_DIRS = {".git", "__pycache__"}
EXCLUDED_FILENAMES = {"MANIFEST_K3.sha256.json"}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _collect_files(root: Path = ROOT) -> Dict[str, str]:
    entries: Dict[str, str] = {}
    manifest_target = root / "MANIFEST_K3.sha256.json"
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        if path == manifest_target or path.name in EXCLUDED_FILENAMES:
            continue
        if path.suffix.lower() not in INCLUDED_SUFFIXES and path.name not in INCLUDED_FILENAMES:
            continue
        rel = path.relative_to(root).as_posix()
        entries[rel] = _sha256_file(path)
    return entries


def _bundle_digest(files: Dict[str, str]) -> str:
    canonical = json.dumps(files, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def seal(root: Path = ROOT) -> Dict[str, object]:
    files = _collect_files(root)
    manifest: Dict[str, object] = {
        "manifest_id": "SUPELA-K3-OMEGA-MANIFEST-v1.1",
        "status": "SCELLEMENT_FINAL_INTERDIT_SANS_TPM_ET_AUDIT",
        "file_count": len(files),
        "files": files,
        "bundle_sha256": _bundle_digest(files),
    }
    manifest_path = root / "MANIFEST_K3.sha256.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"MANIFEST SEALED: {len(files)} files, bundle_sha256={manifest['bundle_sha256']}")
    return manifest


def verify(root: Path = ROOT) -> int:
    manifest_path = root / "MANIFEST_K3.sha256.json"
    if not manifest_path.is_file():
        print("MANIFEST MISSING")
        return 1
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_files: Dict[str, str] = manifest.get("files", {})
    actual_files = _collect_files(root)

    if set(expected_files.keys()) != set(actual_files.keys()):
        missing = sorted(set(expected_files.keys()) - set(actual_files.keys()))
        extra = sorted(set(actual_files.keys()) - set(expected_files.keys()))
        print(f"MANIFEST MISMATCH: missing={missing}, extra={extra}")
        return 1

    mismatches = [k for k, v in expected_files.items() if actual_files.get(k) != v]
    if mismatches:
        print(f"MANIFEST HASH MISMATCH: {mismatches}")
        return 1

    if _bundle_digest(actual_files) != manifest.get("bundle_sha256"):
        print("MANIFEST BUNDLE HASH MISMATCH")
        return 1

    print(f"MANIFEST OK: {len(actual_files)} files verified, bundle_sha256={manifest['bundle_sha256']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Seal or verify Supela-K3-Omega SHA-256 manifest.")
    parser.add_argument("--verify", action="store_true", help="Verify files against MANIFEST_K3.sha256.json")
    args = parser.parse_args()
    if args.verify:
        return verify()
    seal()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
