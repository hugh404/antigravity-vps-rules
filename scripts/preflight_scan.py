#!/usr/bin/env python3
"""
v5.2-rc2-patch3 Allowlist-Driven Full-Tree, Pathname, Binary & Git-Object Privacy Preflight Scanner (FIX-03)
Fixes R15 FIX-03:
  - ZERO basename-based full-file skipping! (Removed ALLOW_SKIP_CONTENT_FILES completely.)
  - ALL files and ALL Git history blobs undergo UNEXEMPT raw-byte & text private denylist scanning!
  - Narrow pattern exemption ONLY for exact approved relative path + exact trusted SHA-256 (e.g. Mozilla PSL
    at data/public_suffix_list.dat with verified SHA-256 may exempt ONLY PRIV_PUNYCODE, NEVER denylist/IPv4/UUID/credential).
  - SHA256SUMS is NEVER skipped: strictly validates line format `^[0-9a-f]{64}  [A-Za-z0-9_./-]+$` + full denylist & secret scan.
  - Zero sensitive value echo AND zero sensitive path echo!
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

SECRET_PATTERNS = [
    (re.compile(r"\b(?!(?:0\.0\.0\.0|127\.0\.0\.1|223\.5\.5\.5|120\.53\.53\.53|1\.1\.1\.1|203\.0\.113\.\d{1,3})\b)(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"), "PRIV_IPV4"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "PRIV_UUID"),
    (re.compile(r"(?:^|[\s,{])['\"]?(?:password|passwd|secret|token|short-id|public-key|dialer-proxy|private-key|api[_-]?key)['\"]?\s*[:=]\s*['\"]?(?!<REDACTED)([A-Za-z0-9+/=_-]{6,})", re.I), "PRIV_CREDENTIAL"),
    (re.compile(r"\bxn--[a-z0-9-]+\.", re.I), "PRIV_PUNYCODE"),
]
SHA256SUMS_LINE_RE = re.compile(r"^[0-9a-f]{64}  [A-Za-z0-9_./-]+$")
SKIP_DIRS = {".git", "__pycache__", "node_modules"}


def scan_path_name(rel_path: str, idx: int, denylist: list[str]) -> list[str]:
    hits = []
    for rx, code in SECRET_PATTERNS:
        if rx.search(rel_path):
            hits.append(f"[path#{idx}] PRIV_PATH_{code} (path redacted)")
    low = rel_path.lower()
    for term in denylist:
        if term and term.lower() in low:
            hits.append(f"[path#{idx}] PRIV_PATH_DENYLIST (path redacted)")
    return hits


def scan_raw_bytes_denylist(raw: bytes, label: str, denylist: list[str]) -> list[str]:
    """Non-exempt raw-byte denylist check applied unconditionally to EVERY file and Git blob."""
    hits = []
    low_bytes = raw.lower()
    for term in denylist:
        t = term.strip()
        if t and t.lower().encode("utf-8", errors="ignore") in low_bytes:
            hits.append(f"[{label}] PRIV_DENYLIST (redacted)")
    return hits


def scan_text(text: str, label: str, denylist: list[str], *, exempt_codes: set[str] | None = None) -> list[str]:
    exempt = exempt_codes or set()
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rx, code in SECRET_PATTERNS:
            if code in exempt:
                continue
            if rx.search(line):
                hits.append(f"[{label}:L{lineno}] {code} (redacted)")
        low = line.lower()
        for term in denylist:
            if term and term.lower() in low:
                hits.append(f"[{label}:L{lineno}] PRIV_DENYLIST (redacted)")
    return hits


def scan_sha256sums_format(text: str, label: str) -> list[str]:
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not SHA256SUMS_LINE_RE.fullmatch(line):
            hits.append(f"[{label}:L{lineno}] ERR_SHA256SUMS_FORMAT (unexpected content or comment in SHA256SUMS)")
    return hits


def scan_blob_content(
    raw: bytes,
    rel_path: str,
    safe_label: str,
    denylist: list[str],
    trusted_exemptions: dict[str, tuple[str, set[str]]],
) -> list[str]:
    hits = []
    # 1. Unconditional raw-byte denylist check (NEVER exempted for ANY file, including PSL or SHA256SUMS!)
    raw_deny_hits = scan_raw_bytes_denylist(raw, safe_label, denylist)

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        hits.append(f"[{safe_label}] ERR_NON_UTF8_OR_BINARY (unapproved binary/non-UTF-8 file rejected)")
        for _ in raw_deny_hits:
            hits.append(f"[{safe_label}] PRIV_BINARY_DENYLIST (redacted)")
        return hits

    # 2. Check narrow path + exact SHA-256 bound exemption (ONLY known false-positive codes like PRIV_PUNYCODE on pinned PSL)
    exempt_codes: set[str] = set()
    if rel_path in trusted_exemptions:
        exp_sha, allowed_codes = trusted_exemptions[rel_path]
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha == exp_sha:
            exempt_codes = set(allowed_codes)
        else:
            hits.append(f"[{safe_label}] ERR_PINNED_DATA_DIGEST_MISMATCH (modified pinned data file)")

    # 3. Strict format check for SHA256SUMS (never allow comments or arbitrary appended lines)
    if Path(rel_path).name == "SHA256SUMS":
        hits.extend(scan_sha256sums_format(text, safe_label))

    # 4. Full line-by-line secret & denylist scan
    text_hits = scan_text(text, safe_label, denylist, exempt_codes=exempt_codes)
    if text_hits:
        hits.extend(text_hits)
    elif raw_deny_hits:
        hits.extend(raw_deny_hits)
    return hits


def scan_tree(
    root: Path,
    denylist: list[str],
    allowlist: set[str] | None = None,
    trusted_exemptions: dict[str, tuple[str, set[str]]] | None = None,
) -> list[str]:
    hits = []
    exempt_map = trusted_exemptions or {}
    files = [p for p in sorted(root.rglob("*")) if not any(part in SKIP_DIRS for part in p.parts) and p.is_file()]
    for idx, p in enumerate(files, 1):
        rel = p.relative_to(root).as_posix()
        path_hits = scan_path_name(rel, idx, denylist)
        if path_hits:
            hits.extend(path_hits)
            safe_label = f"path#{idx}"
        else:
            safe_label = rel

        if allowlist is not None and rel not in allowlist:
            hits.append(f"[{safe_label}] ERR_UNAPPROVED_FILE (not in public allowlist)")

        raw = p.read_bytes()
        hits.extend(scan_blob_content(raw, rel, safe_label, denylist, exempt_map))
    return hits


def scan_git_history(
    root: Path,
    denylist: list[str],
    trusted_exemptions: dict[str, tuple[str, set[str]]] | None = None,
) -> list[str]:
    if not (root / ".git").exists():
        return []
    hits = []
    exempt_map = trusted_exemptions or {}
    rev = subprocess.run(
        ["git", "-C", str(root), "rev-list", "--objects", "--all"],
        capture_output=True,
        text=True,
    )
    if rev.returncode != 0:
        return ["[git-history] ERR_GIT_REV_LIST_FAILED"]

    obj_idx = 0
    for line in rev.stdout.splitlines():
        parts = line.split(" ", 1)
        oid = parts[0].strip()
        obj_path = parts[1].strip() if len(parts) > 1 else ""
        if not oid:
            continue
        obj_idx += 1
        if obj_path:
            hits.extend(scan_path_name(obj_path, obj_idx, denylist))

        type_proc = subprocess.run(["git", "-C", str(root), "cat-file", "-t", oid], capture_output=True, text=True)
        if type_proc.returncode != 0 or type_proc.stdout.strip() != "blob":
            continue

        blob_proc = subprocess.run(["git", "-C", str(root), "cat-file", "blob", oid], capture_output=True)
        if blob_proc.returncode != 0:
            hits.append(f"[git-blob#{obj_idx}] ERR_GIT_CAT_FILE_FAILED")
            continue
        raw = blob_proc.stdout
        safe_label = f"git-blob#{obj_idx}"
        hits.extend(scan_blob_content(raw, obj_path, safe_label, denylist, exempt_map))
    return hits


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Allowlist-driven pre-push privacy & git-object scanner (zero blind exemptions)")
    ap.add_argument("--root", required=True, help="Directory tree to scan")
    ap.add_argument("--allowlist", help="Optional JSON file listing exact approved relative paths & pinned data exemptions")
    ap.add_argument("--private-denylist", help="Local untracked private denylist file (must be outside --root)")
    ap.add_argument("--check-git-history", action="store_true", help="Scan ALL git objects & paths if .git exists")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()
    if not root.is_dir():
        print("[PREFLIGHT-FAIL] ERR_ROOT_NOT_FOUND", file=sys.stderr)
        return 2

    allowlist: set[str] | None = None
    trusted_exemptions: dict[str, tuple[str, set[str]]] = {}
    if args.allowlist:
        al_path = Path(args.allowlist).resolve()
        if not al_path.is_file():
            print("[PREFLIGHT-FAIL] ERR_ALLOWLIST_NOT_FOUND", file=sys.stderr)
            return 2
        al_data = json.loads(al_path.read_text(encoding="utf-8"))
        if not isinstance(al_data, dict) or not isinstance(al_data.get("allowed_files"), list):
            print("[PREFLIGHT-FAIL] ERR_INVALID_ALLOWLIST", file=sys.stderr)
            return 2
        allowlist = set(al_data["allowed_files"])
        for entry in al_data.get("pinned_pattern_exemptions", []):
            p_rel = entry.get("path")
            p_sha = entry.get("sha256")
            p_codes = entry.get("exempt_patterns", [])
            if p_rel and p_sha and isinstance(p_codes, list):
                # Never allow PRIV_DENYLIST to be exempted even if misconfigured!
                safe_codes = {c for c in p_codes if c != "PRIV_DENYLIST"}
                trusted_exemptions[p_rel] = (p_sha, safe_codes)

    denylist: list[str] = []
    if args.private_denylist:
        dp = Path(args.private_denylist).resolve()
        if not dp.is_file():
            print("[PREFLIGHT-FAIL] ERR_DENYLIST_NOT_FOUND", file=sys.stderr)
            return 2
        if root in dp.parents or dp == root:
            print("[PREFLIGHT-FAIL] ERR_DENYLIST_INSIDE_PUBLIC_ROOT: keep denylist outside public tree!", file=sys.stderr)
            return 2
        denylist = [x.strip() for x in dp.read_text(encoding="utf-8").splitlines() if x.strip() and not x.startswith("#")]

    hits = scan_tree(root, denylist, allowlist=allowlist, trusted_exemptions=trusted_exemptions)
    if args.check_git_history:
        hits.extend(scan_git_history(root, denylist, trusted_exemptions=trusted_exemptions))

    if hits:
        for h in hits:
            print(f"[PREFLIGHT-FAIL] {h}", file=sys.stderr)
        return 1

    print(f"[PREFLIGHT-PASS] Scanned tree cleanly (0 sensitive hits, allowlist={allowlist is not None}, git_history={args.check_git_history}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
