#!/usr/bin/env python3
"""
v5.2-rc2-patch3 Independent Trusted LKG Snapshot & File-Level Transactional Restore Tool (FIX-04 / A5)
Fixes R15 FIX-04:
  - Controlled file-level transactional dual-file restore (precondition: client stopped / update quiesced;
    crash/power-loss/concurrent-read runtime drills remain Stage B):
      1. Verifies snapshot against external independent manifest_sha256 BEFORE touching any target file.
      2. Captures pre-restore state (existence + SHA-256) and backs up existing target files into a temp backup dir.
      3. Stages & verifies BOTH new files BEFORE any os.replace().
      4. On ANY replacement failure OR post-restore digest mismatch, rolls back ALL replaced targets to their exact
         original state (restoring backup or unlinking newly created files if they did not previously exist) and
         verifies post-rollback consistency!
      5. If rollback itself fails, preserves backup directory as recovery evidence and exits non-zero with explicit
         CRITICAL manual-recovery error (NEVER claims success!).
  - Never modifies unrelated .mrs or other client caches.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
import yaml

REQUIRED_LKG_FILES = ("antigravity_ai_custom.yaml", "antigravity_direct_custom.yaml")
ALLOWED_SNAP_ENTRIES = set(REQUIRED_LKG_FILES) | {"lkg_manifest.json"}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def count_yaml_payload(path: Path) -> int:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("payload"), list) or len(doc["payload"]) == 0:
        raise ValueError(f"Invalid or empty payload YAML: {path.name}")
    return len(doc["payload"])


def create_snapshot(version: str, ai_src: Path, dir_src: Path, snap_root: Path, trust_anchor_out: Path | None = None) -> tuple[Path, str]:
    if not version or "/" in version or "\\" in version or ".." in version:
        raise ValueError("Invalid LKG version name")
    snap_root.mkdir(parents=True, exist_ok=True)
    dest = snap_root / version
    if dest.exists():
        raise FileExistsError(f"Immutable LKG snapshot already exists: {version}")

    stage_dir = Path(tempfile.mkdtemp(prefix=f".staging_{version}_", dir=str(snap_root)))
    try:
        ai_dst = stage_dir / REQUIRED_LKG_FILES[0]
        dir_dst = stage_dir / REQUIRED_LKG_FILES[1]
        shutil.copy2(ai_src, ai_dst)
        shutil.copy2(dir_src, dir_dst)
        meta = {
            "version": version,
            "files": {
                REQUIRED_LKG_FILES[0]: {
                    "sha256": sha256_file(ai_dst),
                    "ruleCount": count_yaml_payload(ai_dst),
                },
                REQUIRED_LKG_FILES[1]: {
                    "sha256": sha256_file(dir_dst),
                    "ruleCount": count_yaml_payload(dir_dst),
                },
            },
        }
        manifest_path = stage_dir / "lkg_manifest.json"
        manifest_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")
        manifest_sha = sha256_file(manifest_path)
        os.replace(stage_dir, dest)
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise

    if trust_anchor_out:
        trust_anchor_out.parent.mkdir(parents=True, exist_ok=True)
        anchor = {
            "version": version,
            "manifest_sha256": manifest_sha,
        }
        trust_anchor_out.write_text(json.dumps(anchor, indent=2) + "\n", encoding="utf-8", newline="\n")

    return dest, manifest_sha


def verify_snapshot(snap_dir: Path, expected_manifest_sha256: str) -> dict:
    if not expected_manifest_sha256 or len(expected_manifest_sha256) != 64:
        raise ValueError("Missing or invalid external expected_manifest_sha256 trust anchor")
    if not snap_dir.is_dir() or snap_dir.is_symlink():
        raise FileNotFoundError("Invalid snapshot directory")

    snap_resolved = snap_dir.resolve()
    entries = {p.name for p in snap_dir.iterdir()}
    extra = entries - ALLOWED_SNAP_ENTRIES
    missing = ALLOWED_SNAP_ENTRIES - entries
    if extra:
        raise ValueError(f"Unexpected extra file(s) in LKG snapshot: {sorted(extra)}")
    if missing:
        raise FileNotFoundError(f"Missing required LKG snapshot file(s): {sorted(missing)}")

    meta_path = snap_dir / "lkg_manifest.json"
    if meta_path.is_symlink():
        raise ValueError("Symlink forbidden for lkg_manifest.json")
    actual_manifest_sha = sha256_file(meta_path)
    if actual_manifest_sha != expected_manifest_sha256:
        raise ValueError("LKG manifest trust anchor SHA-256 mismatch (possible dual tampering!)")

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if not isinstance(meta, dict) or not isinstance(meta.get("files"), dict):
        raise ValueError("Malformed lkg_manifest.json")
    if set(meta["files"].keys()) != set(REQUIRED_LKG_FILES):
        raise ValueError(f"LKG manifest files key set mismatch: {sorted(meta['files'].keys())}")

    for fname in REQUIRED_LKG_FILES:
        exp = meta["files"][fname]
        fp = snap_dir / fname
        if fp.is_symlink() or fp.resolve().parent != snap_resolved:
            raise ValueError(f"Path traversal or symlink rejected for {fname}")
        if not fp.is_file():
            raise FileNotFoundError(f"Missing LKG file: {fname}")
        if sha256_file(fp) != exp.get("sha256"):
            raise ValueError(f"LKG SHA-256 mismatch for {fname}")
        if count_yaml_payload(fp) != exp.get("ruleCount"):
            raise ValueError(f"LKG ruleCount mismatch for {fname}")
    return meta


def restore_snapshot(snap_dir: Path, target_ruleset_dir: Path, expected_manifest_sha256: str) -> list[str]:
    meta = verify_snapshot(snap_dir, expected_manifest_sha256)
    target_ruleset_dir.mkdir(parents=True, exist_ok=True)

    # 1. Capture pre-restore state & backup existing targets BEFORE any modification
    backup_dir = Path(tempfile.mkdtemp(prefix=".lkg_backup_", dir=str(target_ruleset_dir)))
    pre_state: dict[str, dict] = {}
    staged: list[tuple[str, Path, Path]] = []
    replaced: list[str] = []

    try:
        for fname in REQUIRED_LKG_FILES:
            final_dst = target_ruleset_dir / fname
            if final_dst.exists():
                orig_sha = sha256_file(final_dst)
                bak_path = backup_dir / fname
                shutil.copy2(final_dst, bak_path)
                pre_state[fname] = {"existed": True, "sha256": orig_sha, "backup": bak_path}
            else:
                pre_state[fname] = {"existed": False, "sha256": None, "backup": None}

        # 2. Stage & verify BOTH new files before touching either target
        for fname in REQUIRED_LKG_FILES:
            tmp_dst = target_ruleset_dir / f".{fname}.lkg.tmp"
            shutil.copy2(snap_dir / fname, tmp_dst)
            if sha256_file(tmp_dst) != meta["files"][fname]["sha256"]:
                raise RuntimeError(f"Staged file digest mismatch for {fname}")
            staged.append((fname, tmp_dst, target_ruleset_dir / fname))

        # 3. Execute replacements while tracking modified targets
        for fname, tmp_dst, final_dst in staged:
            os.replace(tmp_dst, final_dst)
            replaced.append(fname)

        # 4. Post-restore verification of BOTH targets
        for fname in REQUIRED_LKG_FILES:
            final_dst = target_ruleset_dir / fname
            if not final_dst.is_file() or sha256_file(final_dst) != meta["files"][fname]["sha256"]:
                raise RuntimeError(f"Post-restore digest verification failed for {fname}")

    except Exception as orig_exc:
        # Clean up any leftover staged temp files
        for _, tmp_dst, _ in staged:
            if tmp_dst.exists():
                try:
                    tmp_dst.unlink()
                except OSError:
                    pass

        # Full transactional rollback of ALL replaced files to exact pre-restore state
        rollback_errors: list[str] = []
        for fname in reversed(replaced):
            final_dst = target_ruleset_dir / fname
            st = pre_state[fname]
            try:
                if st["existed"]:
                    rb_tmp = target_ruleset_dir / f".{fname}.lkg.rb.tmp"
                    shutil.copy2(st["backup"], rb_tmp)
                    os.replace(rb_tmp, final_dst)
                else:
                    if final_dst.exists():
                        final_dst.unlink()
            except Exception as rb_exc:
                rollback_errors.append(f"{fname}: {rb_exc}")

        # Verify post-rollback consistency for BOTH files
        if not rollback_errors:
            for fname in REQUIRED_LKG_FILES:
                final_dst = target_ruleset_dir / fname
                st = pre_state[fname]
                if st["existed"]:
                    if not final_dst.is_file() or sha256_file(final_dst) != st["sha256"]:
                        rollback_errors.append(f"{fname}: post-rollback digest mismatch")
                else:
                    if final_dst.exists():
                        rollback_errors.append(f"{fname}: file still exists after rollback")

        if rollback_errors:
            # CRITICAL: Preserve backup_dir as recovery evidence and NEVER report success!
            raise RuntimeError(
                f"CRITICAL_ROLLBACK_FAILED: restore error ({orig_exc}); rollback errors ({'; '.join(rollback_errors)}); "
                f"recovery backups preserved at {backup_dir}"
            ) from orig_exc

        # Rollback verified clean -> remove backup_dir and still re-raise non-zero failure!
        shutil.rmtree(backup_dir, ignore_errors=True)
        raise RuntimeError(f"LKG_RESTORE_ROLLED_BACK: {orig_exc}; both targets cleanly restored to pre-restore state") from orig_exc

    # Success -> remove backup_dir
    shutil.rmtree(backup_dir, ignore_errors=True)
    return list(REQUIRED_LKG_FILES)


def resolve_expected_sha(expected_sha: str | None, trust_anchor: str | None) -> str:
    if expected_sha:
        return expected_sha.strip()
    if trust_anchor:
        ta = json.loads(Path(trust_anchor).read_text(encoding="utf-8"))
        val = ta.get("manifest_sha256")
        if isinstance(val, str) and len(val.strip()) == 64:
            return val.strip()
    raise ValueError("Must supply --expected-manifest-sha256 or --trust-anchor")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Independent trusted LKG snapshot & file-level transactional restore utility")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_c = sub.add_parser("create")
    p_c.add_argument("--version", required=True)
    p_c.add_argument("--ai", required=True)
    p_c.add_argument("--direct", required=True)
    p_c.add_argument("--snap-root", required=True)
    p_c.add_argument("--trust-anchor-out", help="Write external independent manifest SHA-256 trust anchor JSON")

    p_v = sub.add_parser("verify")
    p_v.add_argument("--snap-dir", required=True)
    p_v.add_argument("--expected-manifest-sha256", help="Externally trusted lkg_manifest.json SHA-256")
    p_v.add_argument("--trust-anchor", help="External trust anchor JSON produced at snapshot creation")

    p_r = sub.add_parser("restore")
    p_r.add_argument("--snap-dir", required=True)
    p_r.add_argument("--target-dir", required=True)
    p_r.add_argument("--expected-manifest-sha256", help="Externally trusted lkg_manifest.json SHA-256")
    p_r.add_argument("--trust-anchor", help="External trust anchor JSON produced at snapshot creation")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "create":
            dest, msha = create_snapshot(
                args.version,
                Path(args.ai),
                Path(args.direct),
                Path(args.snap_root),
                Path(args.trust_anchor_out) if args.trust_anchor_out else None,
            )
            print(f"[LKG-OK] Created immutable snapshot at {dest} (manifest_sha256={msha})")
        elif args.cmd == "verify":
            exp_sha = resolve_expected_sha(args.expected_manifest_sha256, args.trust_anchor)
            meta = verify_snapshot(Path(args.snap_dir), exp_sha)
            print(f"[LKG-OK] Verified snapshot {meta['version']} against external trust anchor")
        elif args.cmd == "restore":
            exp_sha = resolve_expected_sha(args.expected_manifest_sha256, args.trust_anchor)
            restored = restore_snapshot(Path(args.snap_dir), Path(args.target_dir), exp_sha)
            print(f"[LKG-OK] Transactionally restored {len(restored)} files without touching unrelated .mrs caches")
        return 0
    except Exception as exc:
        print(f"[LKG-FAIL] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
