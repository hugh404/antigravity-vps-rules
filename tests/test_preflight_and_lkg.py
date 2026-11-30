#!/usr/bin/env python3
"""
v5.2-rc2-patch3 Preflight (Zero Blind Exemptions) & LKG File-Level Transactional Restore Tests (FIX-03 & FIX-04)
Uses Path(__file__).resolve() relative paths.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import lkg_snapshot

PREFLIGHT = REPO_ROOT / "scripts" / "preflight_scan.py"
LKG = REPO_ROOT / "scripts" / "lkg_snapshot.py"
AI_SEED = REPO_ROOT / "rules" / "ai_custom.yaml"
DIR_SEED = REPO_ROOT / "rules" / "direct_custom.yaml"
PSL_FILE = REPO_ROOT / "data" / "public_suffix_list.dat"
ALLOWLIST_FILE = REPO_ROOT / "PUBLIC_ALLOWLIST.json"

results = []


def run_case(cid: str, name: str, fn):
    detail = fn()
    results.append({"id": cid, "category": "preflight_lkg", "name": name, "status": "PASS", "detail": detail})
    print(f"[PASS] {cid} (preflight_lkg) | {name} => {detail}")


def _t_preflight():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "pub_repo"
        root.mkdir()
        deny = Path(td) / "local_denylist.txt"
        synth_val = "super-private-node-7749.example"
        deny.write_text(synth_val + "\n", encoding="utf-8")

        (root / "README.md").write_text("Clean public rules repo\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "clean init"], check=True)

        p_ok = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(root), "--private-denylist", str(deny), "--check-git-history"], capture_output=True, text=True)
        assert p_ok.returncode == 0, p_ok.stderr

        (root / "leaked.txt").write_text(f"host={synth_val}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "oops leak"], check=True)
        (root / "leaked.txt").unlink()
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "remove file"], check=True)

        p_hist = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(root), "--private-denylist", str(deny), "--check-git-history"], capture_output=True, text=True)
        assert p_hist.returncode == 1 and "PRIV_DENYLIST" in p_hist.stderr, (p_hist.returncode, p_hist.stderr)
        assert synth_val not in p_hist.stderr and synth_val not in p_hist.stdout

        bad_deny = root / "denylist.txt"
        bad_deny.write_text("foo\n", encoding="utf-8")
        p_in = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(root), "--private-denylist", str(bad_deny)], capture_output=True, text=True)
        assert p_in.returncode == 2 and "ERR_DENYLIST_INSIDE_PUBLIC_ROOT" in p_in.stderr
    return "clean=0, deleted-commit git-object leak=1 (0 echo), denylist-inside-root=2"
run_case("A5-PREFLIGHT-GIT", "Full-tree & git-object preflight with zero secret echo", _t_preflight)


def _t_r14_preflight_counterexamples():
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        deny = tdp / "deny.txt"
        synth_term = "SYNTH_TERM_987654"
        deny.write_text(synth_term + "\n", encoding="utf-8")

        d1 = tdp / "case1"
        d1.mkdir()
        (d1 / "cfg.yaml").write_text("pass" + "word: TEST_ONLY_SYNTHETIC_VALUE_12345\n", encoding="utf-8")
        p1 = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(d1)], capture_output=True, text=True)
        assert p1.returncode == 1 and "PRIV_CREDENTIAL" in p1.stderr and "TEST_ONLY_SYNTHETIC_VALUE_12345" not in p1.stderr

        d2 = tdp / "case2"
        d2.mkdir()
        (d2 / "blob.bin").write_bytes(b"\xff\xfe\x00\x80" + synth_term.encode("utf-8") + b"\x81\x82")
        p2 = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(d2), "--private-denylist", str(deny)], capture_output=True, text=True)
        assert p2.returncode == 1 and "ERR_NON_UTF8_OR_BINARY" in p2.stderr and "PRIV_BINARY_DENYLIST" in p2.stderr
        assert synth_term not in p2.stderr

        d3 = tdp / "case3"
        d3.mkdir()
        (d3 / f"{synth_term}.txt").write_text("clean content only\n", encoding="utf-8")
        p3 = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(d3), "--private-denylist", str(deny)], capture_output=True, text=True)
        assert p3.returncode == 1 and "PRIV_PATH_DENYLIST" in p3.stderr
        assert synth_term not in p3.stderr and synth_term not in p3.stdout

        d4 = tdp / "case4"
        d4.mkdir()
        (d4 / "README.md").write_text("ok\n", encoding="utf-8")
        (d4 / "unapproved.txt").write_text("extra\n", encoding="utf-8")
        al = tdp / "allowlist.json"
        al.write_text(json.dumps({"allowed_files": ["README.md"]}), encoding="utf-8")
        p4 = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(d4), "--allowlist", str(al)], capture_output=True, text=True)
        assert p4.returncode == 1 and "ERR_UNAPPROVED_FILE" in p4.stderr

    return "generic password, non-UTF-8 binary, secret-named file (0 path echo), and unapproved file ALL rejected=1"
run_case("R14-PREFLIGHT-HARDENED", "R14-P1-01 password/binary/pathname/allowlist counterexamples", _t_r14_preflight_counterexamples)


def _t_r15_fix03_no_blind_skip():
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        marker = "SYNTH_PSL_MARKER_7741"
        deny = tdp / "deny.txt"
        deny.write_text(marker + "\n", encoding="utf-8")

        # 1. Whitelisted data/public_suffix_list.dat with injected denylist comment -> MUST exit 1!
        d1 = tdp / "psl_inject"
        (d1 / "data").mkdir(parents=True)
        (d1 / "data/public_suffix_list.dat").write_text(f"// {marker}\ncom\n", encoding="utf-8")
        p1 = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(d1), "--allowlist", str(ALLOWLIST_FILE), "--private-denylist", str(deny)], capture_output=True, text=True)
        assert p1.returncode == 1 and "PRIV_DENYLIST" in p1.stderr and marker not in p1.stderr, (p1.returncode, p1.stderr)

        # 2. SHA256SUMS with injected sensitive comment -> MUST exit 1!
        d2 = tdp / "sums_inject"
        d2.mkdir()
        (d2 / "SHA256SUMS").write_text(f"# {marker}\n" + "a" * 64 + "  README.md\n", encoding="utf-8")
        p2 = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(d2), "--private-denylist", str(deny)], capture_output=True, text=True)
        assert p2.returncode == 1 and "ERR_SHA256SUMS_FORMAT" in p2.stderr and "PRIV_DENYLIST" in p2.stderr and marker not in p2.stderr

        # 3. Same basename public_suffix_list.dat at unapproved path -> MUST exit 1!
        d3 = tdp / "psl_wrong_path"
        (d3 / "other").mkdir(parents=True)
        shutil.copy2(PSL_FILE, d3 / "other/public_suffix_list.dat")
        p3 = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(d3), "--allowlist", str(ALLOWLIST_FILE)], capture_output=True, text=True)
        assert p3.returncode == 1 and "ERR_UNAPPROVED_FILE" in p3.stderr and "PRIV_PUNYCODE" in p3.stderr

        # 4. Git history blob for PSL containing private marker (even after replaced with clean PSL) -> MUST exit 1!
        d4 = tdp / "psl_git_hist"
        (d4 / "data").mkdir(parents=True)
        (d4 / "data/public_suffix_list.dat").write_text(f"// {marker}\ncom\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(d4), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(d4), "config", "user.email", "t@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(d4), "config", "user.name", "T"], check=True)
        subprocess.run(["git", "-C", str(d4), "add", "."], check=True)
        subprocess.run(["git", "-C", str(d4), "commit", "-q", "-m", "leaked psl"], check=True)
        shutil.copy2(PSL_FILE, d4 / "data/public_suffix_list.dat")
        subprocess.run(["git", "-C", str(d4), "add", "."], check=True)
        subprocess.run(["git", "-C", str(d4), "commit", "-q", "-m", "clean psl"], check=True)
        p4 = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(d4), "--allowlist", str(ALLOWLIST_FILE), "--private-denylist", str(deny), "--check-git-history"], capture_output=True, text=True)
        assert p4.returncode == 1 and "PRIV_DENYLIST" in p4.stderr and marker not in p4.stderr

        # 5. Clean pinned data/public_suffix_list.dat passes with allowlist + denylist!
        d5 = tdp / "psl_clean"
        (d5 / "data").mkdir(parents=True)
        shutil.copy2(PSL_FILE, d5 / "data/public_suffix_list.dat")
        p5 = subprocess.run([sys.executable, str(PREFLIGHT), "--root", str(d5), "--allowlist", str(ALLOWLIST_FILE), "--private-denylist", str(deny)], capture_output=True, text=True)
        assert p5.returncode == 0, p5.stderr

    return "injected PSL, injected SHA256SUMS, wrong-path PSL & Git-history PSL leak ALL rejected=1; clean pinned PSL=0"
run_case("R15-FIX03-NO-BLIND-SKIP", "FIX-03: zero basename blind skipping for PSL/SHA256SUMS & Git history", _t_r15_fix03_no_blind_skip)


def _t_lkg():
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        snaps = tdp / "lkg_snapshots"
        ruleset = tdp / "ruleset"
        ruleset.mkdir()
        anchor_file = tdp / "external_trust_anchor.json"
        mrs = ruleset / "cn_domain.mrs"
        mrs.write_bytes(b"LEGACY_MRS_BINARY_DATA")
        (ruleset / "antigravity_ai_custom.yaml").write_text("payload: []\n", encoding="utf-8")

        c = subprocess.run([
            sys.executable, str(LKG), "create",
            "--version", "v5.2-rc2-seed", "--ai", str(AI_SEED), "--direct", str(DIR_SEED),
            "--snap-root", str(snaps), "--trust-anchor-out", str(anchor_file),
        ], capture_output=True, text=True)
        assert c.returncode == 0, c.stderr

        snap_dir = snaps / "v5.2-rc2-seed"
        r = subprocess.run([
            sys.executable, str(LKG), "restore",
            "--snap-dir", str(snap_dir), "--target-dir", str(ruleset),
            "--trust-anchor", str(anchor_file),
        ], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert mrs.read_bytes() == b"LEGACY_MRS_BINARY_DATA"
        assert "contribution.usercontent.google.com" in (ruleset / "antigravity_ai_custom.yaml").read_text(encoding="utf-8")

        orig_ai_bytes = (snap_dir / "antigravity_ai_custom.yaml").read_bytes()
        (snap_dir / "antigravity_ai_custom.yaml").write_text("payload:\n  - DOMAIN,tampered.example.invalid\n", encoding="utf-8")
        v_bad = subprocess.run([sys.executable, str(LKG), "verify", "--snap-dir", str(snap_dir), "--trust-anchor", str(anchor_file)], capture_output=True, text=True)
        assert v_bad.returncode == 1 and "SHA-256 mismatch" in v_bad.stderr

        mpath = snap_dir / "lkg_manifest.json"
        orig_manifest_bytes = mpath.read_bytes()
        meta = json.loads(orig_manifest_bytes.decode("utf-8"))
        meta["files"]["antigravity_ai_custom.yaml"]["sha256"] = hashlib.sha256((snap_dir / "antigravity_ai_custom.yaml").read_bytes()).hexdigest()
        mpath.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        v_dual = subprocess.run([sys.executable, str(LKG), "verify", "--snap-dir", str(snap_dir), "--trust-anchor", str(anchor_file)], capture_output=True, text=True)
        assert v_dual.returncode == 1 and "trust anchor SHA-256 mismatch" in v_dual.stderr

        (snap_dir / "antigravity_ai_custom.yaml").write_bytes(orig_ai_bytes)
        mpath.write_bytes(orig_manifest_bytes)
        (snap_dir / "unexpected.yaml").write_text("payload: []\n", encoding="utf-8")
        v_extra = subprocess.run([sys.executable, str(LKG), "verify", "--snap-dir", str(snap_dir), "--trust-anchor", str(anchor_file)], capture_output=True, text=True)
        assert v_extra.returncode == 1 and "Unexpected extra file" in v_extra.stderr

        (snap_dir / "unexpected.yaml").unlink()
        (snap_dir / "antigravity_direct_custom.yaml").unlink()
        v_miss = subprocess.run([sys.executable, str(LKG), "verify", "--snap-dir", str(snap_dir), "--trust-anchor", str(anchor_file)], capture_output=True, text=True)
        assert v_miss.returncode == 1 and "Missing required LKG snapshot file" in v_miss.stderr

    return "create/verify/restore=0, .mrs preserved, dual payload+manifest tamper=1, extra/missing file=1"
run_case("A5-LKG-FILE", "Independent LKG trust anchor, dual-tamper/extra/missing rejection & restore", _t_lkg)


def _t_r15_fix04_lkg_fault_injection():
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        snaps = tdp / "snaps"
        snap_dir, msha = lkg_snapshot.create_snapshot("v5.2-tx", AI_SEED, DIR_SEED, snaps)
        old_ai = b"payload:\n  - DOMAIN,old-ai.example.invalid\n"
        old_dir = b"payload:\n  - DOMAIN,old-dir.example.invalid\n"
        real_replace = os.replace

        # 1. First os.replace fails -> both stay original, .mrs untouched
        t1 = tdp / "t1"; t1.mkdir()
        (t1 / "antigravity_ai_custom.yaml").write_bytes(old_ai)
        (t1 / "antigravity_direct_custom.yaml").write_bytes(old_dir)
        (t1 / "cn_domain.mrs").write_bytes(b"MRS1")
        with patch("os.replace", side_effect=OSError("fail first replace")):
            try:
                lkg_snapshot.restore_snapshot(snap_dir, t1, msha)
                raise AssertionError("Should have failed on first replace")
            except RuntimeError as exc:
                assert "LKG_RESTORE_ROLLED_BACK" in str(exc)
        assert (t1 / "antigravity_ai_custom.yaml").read_bytes() == old_ai
        assert (t1 / "antigravity_direct_custom.yaml").read_bytes() == old_dir
        assert (t1 / "cn_domain.mrs").read_bytes() == b"MRS1"

        # 2. Second os.replace fails -> first file rolled back to old_ai, ZERO mixed state!
        t2 = tdp / "t2"; t2.mkdir()
        (t2 / "antigravity_ai_custom.yaml").write_bytes(old_ai)
        (t2 / "antigravity_direct_custom.yaml").write_bytes(old_dir)
        (t2 / "cn_domain.mrs").write_bytes(b"MRS2")
        cnt2 = {"n": 0}
        def fail_second(src, dst):
            cnt2["n"] += 1
            if cnt2["n"] == 2:
                raise OSError("fail second replace")
            return real_replace(src, dst)
        with patch("os.replace", side_effect=fail_second):
            try:
                lkg_snapshot.restore_snapshot(snap_dir, t2, msha)
                raise AssertionError("Should have failed on second replace")
            except RuntimeError as exc:
                assert "LKG_RESTORE_ROLLED_BACK" in str(exc)
        assert (t2 / "antigravity_ai_custom.yaml").read_bytes() == old_ai, "MIXED STATE: AI was not rolled back!"
        assert (t2 / "antigravity_direct_custom.yaml").read_bytes() == old_dir
        assert (t2 / "cn_domain.mrs").read_bytes() == b"MRS2"

        # 3. Targets originally did NOT exist + second replace fails -> first file unlinked!
        t3 = tdp / "t3"; t3.mkdir()
        cnt3 = {"n": 0}
        def fail_second_new(src, dst):
            cnt3["n"] += 1
            if cnt3["n"] == 2:
                raise OSError("fail second replace on fresh dir")
            return real_replace(src, dst)
        with patch("os.replace", side_effect=fail_second_new):
            try:
                lkg_snapshot.restore_snapshot(snap_dir, t3, msha)
                raise AssertionError("Should have failed on second replace (fresh dir)")
            except RuntimeError as exc:
                assert "LKG_RESTORE_ROLLED_BACK" in str(exc)
        assert not (t3 / "antigravity_ai_custom.yaml").exists()
        assert not (t3 / "antigravity_direct_custom.yaml").exists()

        # 4. Rollback itself fails -> CRITICAL_ROLLBACK_FAILED + backup dir preserved!
        t4 = tdp / "t4"; t4.mkdir()
        (t4 / "antigravity_ai_custom.yaml").write_bytes(old_ai)
        (t4 / "antigravity_direct_custom.yaml").write_bytes(old_dir)
        cnt4 = {"n": 0}
        def fail_second_and_rollback(src, dst):
            cnt4["n"] += 1
            if cnt4["n"] >= 2:
                raise OSError(f"injected failure #{cnt4['n']}")
            return real_replace(src, dst)
        with patch("os.replace", side_effect=fail_second_and_rollback):
            try:
                lkg_snapshot.restore_snapshot(snap_dir, t4, msha)
                raise AssertionError("Should have raised CRITICAL_ROLLBACK_FAILED")
            except RuntimeError as exc:
                assert "CRITICAL_ROLLBACK_FAILED" in str(exc)
        backup_dirs = [p for p in t4.iterdir() if p.is_dir() and p.name.startswith(".lkg_backup_")]
        assert len(backup_dirs) == 1 and (backup_dirs[0] / "antigravity_ai_custom.yaml").read_bytes() == old_ai

        # 5. Post-restore digest mismatch -> triggers rollback to old!
        t5 = tdp / "t5"; t5.mkdir()
        (t5 / "antigravity_ai_custom.yaml").write_bytes(old_ai)
        (t5 / "antigravity_direct_custom.yaml").write_bytes(old_dir)
        orig_sha_fn = lkg_snapshot.sha256_file
        sha_calls = {"n": 0}
        def corrupt_post_verify(path):
            sha_calls["n"] += 1
            # Fail during post-restore verification step (after verify_snapshot + pre-state + staging)
            if path == t5 / "antigravity_direct_custom.yaml" and sha_calls["n"] > 8:
                return "0" * 64
            return orig_sha_fn(path)
        with patch.object(lkg_snapshot, "sha256_file", side_effect=corrupt_post_verify):
            try:
                lkg_snapshot.restore_snapshot(snap_dir, t5, msha)
                raise AssertionError("Should have rolled back on post-restore digest mismatch")
            except RuntimeError as exc:
                assert "LKG_RESTORE_ROLLED_BACK" in str(exc) or "CRITICAL_ROLLBACK_FAILED" in str(exc)
        assert (t5 / "antigravity_ai_custom.yaml").read_bytes() == old_ai
        assert (t5 / "antigravity_direct_custom.yaml").read_bytes() == old_dir

    return "first/second replace failure, fresh-target rollback, rollback-failure recovery evidence & post-verify mismatch ALL verified"
run_case("R15-FIX04-LKG-TX", "FIX-04: LKG dual-file fault injection, rollback consistency & critical backup preservation", _t_r15_fix04_lkg_fault_injection)


log_dir = os.environ.get("RC2_LOG_DIR")
if log_dir:
    lp = Path(log_dir)
    lp.mkdir(parents=True, exist_ok=True)
    (lp / "preflight_lkg_results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
print(f"\nPreflight & LKG Suite Total: {len(results)}/{len(results)} PASS")
