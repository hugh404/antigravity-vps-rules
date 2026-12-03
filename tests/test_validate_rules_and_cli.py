#!/usr/bin/env python3
"""
v5.2-rc2-patch3 Gate-1 Library + Real Subprocess CLI E2E + Independent Trust Anchor + PSL + Zero-Echo Suite
Uses Path(__file__).resolve() relative paths so it runs identically from repo root, public_staging, or parent dir.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from validate_rules import (
    PublicSuffixMatcher,
    classify_domain_relation,
    domains_conflict,
    validate_release_bundle,
    validate_single_ruleset,
)

MANIFEST_PATH = REPO_ROOT / "manifest" / "ownership_manifest.v5.2-rc2-patch3.json"
ANCHOR_PATH = REPO_ROOT / "manifest" / "MANIFEST_TRUST_ANCHOR.json"
PSL_PATH = REPO_ROOT / "data" / "public_suffix_list.dat"
AI_SEED_PATH = REPO_ROOT / "rules" / "ai_custom.yaml"
DIR_SEED_PATH = REPO_ROOT / "rules" / "direct_custom.yaml"
REQ_AI_PATH = REPO_ROOT / "rules" / "required_ai_rules.txt"
CLI_SCRIPT = REPO_ROOT / "scripts" / "validate_rules.py"

manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
psl = PublicSuffixMatcher(PSL_PATH)
ai_seed = AI_SEED_PATH.read_text(encoding="utf-8")
dir_seed = DIR_SEED_PATH.read_text(encoding="utf-8")

results = []


def run_case(cid: str, category: str, name: str, fn):
    detail = fn()
    results.append({"id": cid, "category": category, "name": name, "status": "PASS", "detail": detail})
    print(f"[PASS] {cid} ({category}) | {name} => {detail}")


def assert_empty(errs):
    if errs:
        raise AssertionError(f"Expected 0 errors, got {errs}")


# === ORIGINAL 17 PYTHON TESTS REPLAYED ===
run_case("ORIG-PY-01", "original_replay", "G1-VALID-SEED real seed passes", lambda: (
    (errs := validate_release_bundle(ai_seed, dir_seed, manifest, psl=psl)),
    assert_empty(errs),
    "0 errors on real seed bundle"
)[-1])

ORIG_NEG = [
    ("ORIG-PY-02", "G1-NEG-01 Duplicate YAML key", "payload:\n  - DOMAIN,a.example.org\npayload:\n  - DOMAIN,b.example.org\n", "ERR_YAML_DUPLICATE_KEY"),
    ("ORIG-PY-03", "G1-NEG-02 Multi-document YAML", "payload:\n  - DOMAIN,a.example.org\n---\npayload:\n  - DOMAIN,b.example.org\n", "ERR_YAML_MULTIDOC"),
    ("ORIG-PY-04", "G1-NEG-03 Unknown top-level key", "payload:\n  - DOMAIN,a.example.org\nextra: 1\n", "ERR_YAML_UNKNOWN_KEYS"),
    ("ORIG-PY-05", "G1-NEG-04 Non-string payload entry", "payload:\n  - 12345\n  - null\n", "ERR_NON_STRING"),
    ("ORIG-PY-06", "G1-NEG-05 Policy target inside classical payload", "payload:\n  - DOMAIN,a.example.org\n  - DOMAIN,b.example.org,DIRECT\n", "ERR_RULE_ARITY"),
    ("ORIG-PY-07", "G1-NEG-06 Unexpected empty payload", "payload: []\n", "ERR_EMPTY_PAYLOAD"),
    ("ORIG-PY-08", "G1-NEG-07 Overly broad root usercontent.goog", "payload:\n  - DOMAIN-SUFFIX,usercontent.goog\n", "ERR_DOMAIN_BROAD_ROOT"),
    ("ORIG-PY-09", "G1-NEG-08 Multi-tenant pages.dev & PSL co.uk", "payload:\n  - DOMAIN-SUFFIX,pages.dev\n  - DOMAIN-SUFFIX,co.uk\n", "ERR_DOMAIN_PUBLIC_SUFFIX"),
    ("ORIG-PY-10", "G1-NEG-09 Invalid IDNA / empty label", "payload:\n  - DOMAIN,bad..example.org\n", "ERR_DOMAIN_FORMAT"),
    ("ORIG-PY-11", "G1-NEG-10 Wildcard/URL/port/path", "payload:\n  - DOMAIN,*.example.org\n", "ERR_DOMAIN_FORBIDDEN_CHAR"),
    ("ORIG-PY-12", "G1-NEG-11 Unauthorized DOMAIN-KEYWORD", "payload:\n  - DOMAIN-KEYWORD,google\n", "ERR_UNAUTHORIZED_KEYWORD"),
    ("ORIG-PY-13", "G1-NEG-12 Normalized intra-set duplicate", "payload:\n  - DOMAIN,Test.Example.Org\n  - DOMAIN,test.example.org\n", "ERR_DUPLICATE_ENTRY"),
    ("ORIG-PY-14", "G1-NEG-13 Oversized payload >65536 bytes", "payload:\n" + "".join(f"  - DOMAIN,h{i}.example.org\n" for i in range(2800)), "ERR_FILE_SIZE"),
]
for cid, name, yml, code in ORIG_NEG:
    def _t(y=yml, c=code):
        _, errs = validate_single_ruleset(y, authorized_keywords=set(), psl=psl)
        assert any(c in e for e in errs), f"Expected {c} in {errs}"
        return f"rejected with {c}"
    run_case(cid, "original_replay", name, _t)


def _orig_drop():
    prev = [("DOMAIN", f"h{i}.example.org") for i in range(10)]
    _, e1 = validate_single_ruleset("payload:\n  - DOMAIN,h0.example.org\n", authorized_keywords=set(), psl=psl, prev_rules=prev)
    assert any("ERR_ANOMALOUS_DROP" in e for e in e1), e1
    curr9 = "payload:\n" + "".join(f"  - DOMAIN,h{i}.example.org\n" for i in range(1, 10))
    _, e2 = validate_single_ruleset(curr9, authorized_keywords=set(), psl=psl, prev_rules=prev, required_protected_rules=[("DOMAIN", "h0.example.org")])
    assert any("ERR_MISSING_PROTECTED_RULE" in e for e in e2), e2
    return "anomalous drop & sub-threshold protected-rule guard rejected"
run_case("ORIG-PY-15", "original_replay", "G1-NEG-14 Anomalous drop & protected rule guard", _orig_drop)


def _orig_t04():
    e1 = validate_release_bundle("payload:\n  - DOMAIN,store.steampowered.com\n", dir_seed, manifest, psl=psl)
    e2 = validate_release_bundle(ai_seed, "payload:\n  - DOMAIN,play.google.com\n", manifest, psl=psl)
    e3 = validate_release_bundle(ai_seed, "payload:\n  - DOMAIN,old-ai.example.org\n", manifest, psl=psl, prev_ai_rules=[("DOMAIN", "old-ai.example.org")])
    e4 = validate_release_bundle("payload:\n  - DOMAIN,old-dir.example.org\n", dir_seed, manifest, psl=psl, prev_direct_rules=[("DOMAIN", "old-dir.example.org")])
    e5 = validate_release_bundle("payload:\n  - DOMAIN-SUFFIX,shared.example.org\n", "payload:\n  - DOMAIN,sub.shared.example.org\n", manifest, psl=psl)
    for errs, expected_code in (
        (e1, "[protected-route] ERR_CONFLICT"),
        (e2, "[protected-store] ERR_CONFLICT"),
        (e3, "[cross-version-ai-to-direct] ERR_DOWNGRADE"),
        (e4, "[cross-version-direct-to-ai] ERR_HIJACK"),
        (e5, "[cross-set] ERR_CONFLICT"),
    ):
        assert any(expected_code in e for e in errs), f"Expected {expected_code} in {errs}"
    return "all 5 conflict classes rejected"
run_case("ORIG-PY-16", "original_replay", "R11-T04 protected routes & bidirectional cross-version conflicts", _orig_t04)


def _orig_t05():
    _, e1 = validate_single_ruleset("payload:\n  - DOMAIN,203.0.113.10\n", authorized_keywords=set(), psl=psl)
    assert any("PRIV_IPV4" in e for e in e1), e1
    synth_dom = "priv-sub-9981.example"
    _, e2 = validate_single_ruleset(f"payload:\n  - DOMAIN,a.{synth_dom}\n", authorized_keywords=set(), psl=psl, private_denylist=[synth_dom])
    assert any("PRIV_DENYLIST" in e for e in e2) and all(synth_dom not in e for e in e2), e2
    return "IPv4 & denylist rejected with zero echo"
run_case("ORIG-PY-17", "original_replay", "R11-T05 privacy scanner zero echo", _orig_t05)


# === R13 REGRESSION & CLI E2E ===
def _r13_psl_conz():
    _, errs = validate_single_ruleset("payload:\n  - DOMAIN-SUFFIX,co.nz\n", authorized_keywords=set(), psl=psl)
    assert any("ERR_DOMAIN_PUBLIC_SUFFIX" in e for e in errs), errs
    return "Mozilla PSL rejected DOMAIN-SUFFIX,co.nz"
run_case("R13-PSL-CONZ", "r13_regression", "Counterexample A: Mozilla PSL rejects DOMAIN-SUFFIX,co.nz", _r13_psl_conz)


def _r13_kw_suffix():
    rel = classify_domain_relation(("DOMAIN-KEYWORD", "openai"), ("DOMAIN-SUFFIX", "example.org"))
    assert rel == "POTENTIAL_OVERLAP"
    assert domains_conflict(("DOMAIN-KEYWORD", "openai"), ("DOMAIN-SUFFIX", "example.org"), reject_potential_overlap=True) is True
    assert classify_domain_relation(("DOMAIN", "a.example.org"), ("DOMAIN-SUFFIX", "other.org")) == "PROVABLY_DISJOINT"
    return "keyword x suffix classified as POTENTIAL_OVERLAP and conservatively rejected"
run_case("R13-KW-SUFFIX", "r13_regression", "Counterexample B: keyword x suffix conservative overlap", _r13_kw_suffix)


def _r13_priv_zero_echo():
    synth_priv = "private-test-123.example.org"
    _, e1 = validate_single_ruleset(f"payload:\n  - DOMAIN,{synth_priv},DIRECT\n", authorized_keywords=set(), psl=psl, private_denylist=[synth_priv])
    _, e2 = validate_single_ruleset(f"payload: [unclosed {synth_priv}\n", authorized_keywords=set(), psl=psl, private_denylist=[synth_priv])
    assert e1 and e2
    assert all(synth_priv not in e for e in e1 + e2), f"PRIV ECHO LEAKED: {e1 + e2}"
    return "0 synth_priv echo across both malformed-rule and broken-YAML paths"
run_case("R13-PRIV-ECHO", "r13_regression", "R13-P1-01 zero synth_priv echo on malformed rule + broken YAML", _r13_priv_zero_echo)


def _r13_cli_e2e():
    p1 = subprocess.run([sys.executable, str(CLI_SCRIPT), "--ai", "/nonexistent/a.yaml", "--direct", "/nonexistent/d.yaml", "--manifest", "/nonexistent/m.json", "--trust-anchor", str(ANCHOR_PATH), "--required-ai", str(REQ_AI_PATH), "--psl", str(PSL_PATH), "--bootstrap-mode"], capture_output=True, text=True)
    assert p1.returncode != 0

    p2 = subprocess.run([sys.executable, str(CLI_SCRIPT), "--ai", str(AI_SEED_PATH), "--direct", str(DIR_SEED_PATH), "--manifest", str(MANIFEST_PATH), "--trust-anchor", str(ANCHOR_PATH), "--required-ai", str(REQ_AI_PATH), "--psl", str(PSL_PATH)], capture_output=True, text=True)
    assert p2.returncode != 0 and "ERR_MISSING_PREV_RELEASE" in p2.stderr

    p3 = subprocess.run([sys.executable, str(CLI_SCRIPT), "--ai", str(AI_SEED_PATH), "--direct", str(DIR_SEED_PATH), "--manifest", str(MANIFEST_PATH), "--trust-anchor", str(ANCHOR_PATH), "--required-ai", str(REQ_AI_PATH), "--psl", str(PSL_PATH), "--bootstrap-mode"], capture_output=True, text=True)
    assert p3.returncode == 0, p3.stderr

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        prev_ai = tdp / "prev_ai.yaml"
        prev_dir = tdp / "prev_dir.yaml"
        bad_dir = tdp / "bad_dir.yaml"
        prev_ai.write_text("payload:\n  - DOMAIN,contribution.usercontent.google.com\n  - DOMAIN,old-ai.example.org\n", encoding="utf-8")
        prev_dir.write_text("payload:\n  - DOMAIN,dl.steam.clngaa.com\n", encoding="utf-8")
        bad_dir.write_text("payload:\n  - DOMAIN,dl.steam.clngaa.com\n  - DOMAIN,old-ai.example.org\n", encoding="utf-8")
        p4 = subprocess.run([
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(AI_SEED_PATH), "--direct", str(bad_dir),
            "--manifest", str(MANIFEST_PATH), "--trust-anchor", str(ANCHOR_PATH),
            "--required-ai", str(REQ_AI_PATH), "--psl", str(PSL_PATH),
            "--prev-ai", str(prev_ai), "--prev-direct", str(prev_dir),
        ], capture_output=True, text=True)
        assert p4.returncode == 1 and "cross-version-ai-to-direct" in p4.stderr, (p4.returncode, p4.stderr)

    return "CLI E2E: missing-files!=0, no-bootstrap!=0, valid-bootstrap+anchor==0, real-prev-file cross-version==1"
run_case("R13-CLI-E2E", "cli_e2e", "R13-P0-03 real subprocess CLI end-to-end tests", _r13_cli_e2e)


# === R14-P0-03: HARDENING REGRESSION ===
def _r14_cli_manifest_and_trust():
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        empty_man = tdp / "empty_manifest.json"
        empty_man.write_text("{}\n", encoding="utf-8")
        empty_anchor = tdp / "empty_anchor.json"
        empty_anchor.write_text(json.dumps({
            "manifest_sha256": hashlib.sha256(empty_man.read_bytes()).hexdigest(),
            "required_ai_sha256": hashlib.sha256(REQ_AI_PATH.read_bytes()).hexdigest(),
        }), encoding="utf-8")
        steam_ai = tdp / "steam_ai.yaml"
        steam_ai.write_text("payload:\n  - DOMAIN,contribution.usercontent.google.com\n  - DOMAIN,store.steampowered.com\n", encoding="utf-8")

        p_empty = subprocess.run([
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(steam_ai), "--direct", str(DIR_SEED_PATH),
            "--manifest", str(empty_man), "--trust-anchor", str(empty_anchor),
            "--required-ai", str(REQ_AI_PATH), "--psl", str(PSL_PATH), "--bootstrap-mode",
        ], capture_output=True, text=True)
        assert p_empty.returncode != 0 and "ERR_MANIFEST_SCHEMA" in p_empty.stderr, (p_empty.returncode, p_empty.stderr)

        p_noreq = subprocess.run([
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(AI_SEED_PATH), "--direct", str(DIR_SEED_PATH),
            "--manifest", str(MANIFEST_PATH), "--trust-anchor", str(ANCHOR_PATH),
            "--psl", str(PSL_PATH), "--bootstrap-mode",
        ], capture_output=True, text=True)
        assert p_noreq.returncode != 0

        corrupt_prev = tdp / "corrupt_prev.yaml"
        corrupt_prev.write_text("payload: []\n", encoding="utf-8")
        p_hist = subprocess.run([
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(AI_SEED_PATH), "--direct", str(DIR_SEED_PATH),
            "--manifest", str(MANIFEST_PATH), "--trust-anchor", str(ANCHOR_PATH),
            "--required-ai", str(REQ_AI_PATH), "--psl", str(PSL_PATH),
            "--prev-ai", str(corrupt_prev), "--prev-direct", str(DIR_SEED_PATH),
        ], capture_output=True, text=True)
        assert p_hist.returncode != 0 and "ERR_INVALID_PREV_HISTORY" in p_hist.stderr, (p_hist.returncode, p_hist.stderr)

    return "empty {} manifest, missing --required-ai, and corrupt prev history ALL rejected non-zero"
run_case("R14-CLI-HARDENING", "r14_regression", "R14-P0-03 empty manifest, mandatory required-ai & corrupt history", _r14_cli_manifest_and_trust)


# === R15 FIX-02: INDEPENDENT TRUST ANCHOR & STEAM STORE BYPASS (8 SCENARIOS + GIT FIXTURE) ===
def _r15_fix02_independent_anchor():
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        man_copy = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        man_copy["protected_store_and_business_conditions"] = [
            x for x in man_copy["protected_store_and_business_conditions"] if "steampowered.com" not in x
        ]
        weak_man = tdp / "weak_manifest.json"
        weak_man.write_text(json.dumps(man_copy, indent=2) + "\n", encoding="utf-8")
        steam_ai = tdp / "steam_ai.yaml"
        steam_ai.write_text("payload:\n  - DOMAIN,contribution.usercontent.google.com\n  - DOMAIN,store.steampowered.com\n", encoding="utf-8")

        # 1. Modified manifest + original independent anchor -> exit 1
        p1 = subprocess.run([
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(steam_ai), "--direct", str(DIR_SEED_PATH),
            "--manifest", str(weak_man), "--trust-anchor", str(ANCHOR_PATH),
            "--required-ai", str(REQ_AI_PATH), "--psl", str(PSL_PATH), "--bootstrap-mode",
        ], capture_output=True, text=True)
        assert p1.returncode == 1 and "ERR_MANIFEST_TRUST_MISMATCH" in p1.stderr, (p1.returncode, p1.stderr)

        # 2. Modified manifest + omitted --trust-anchor -> exit 2 (argparse mandatory!)
        p2 = subprocess.run([
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(steam_ai), "--direct", str(DIR_SEED_PATH),
            "--manifest", str(weak_man), "--required-ai", str(REQ_AI_PATH),
            "--psl", str(PSL_PATH), "--bootstrap-mode",
        ], capture_output=True, text=True)
        assert p2.returncode == 2, (p2.returncode, p2.stderr)

        # 3. Real local Git fixture: protected 'release' branch vs candidate PR modifying BOTH manifest AND candidate anchor
        git_repo = tdp / "git_fixture"
        (git_repo / "manifest").mkdir(parents=True)
        (git_repo / "rules").mkdir(parents=True)
        shutil.copy2(MANIFEST_PATH, git_repo / "manifest" / MANIFEST_PATH.name)
        shutil.copy2(ANCHOR_PATH, git_repo / "manifest" / "MANIFEST_TRUST_ANCHOR.json")
        shutil.copy2(AI_SEED_PATH, git_repo / "rules" / "ai_custom.yaml")
        shutil.copy2(DIR_SEED_PATH, git_repo / "rules" / "direct_custom.yaml")
        shutil.copy2(REQ_AI_PATH, git_repo / "rules" / "required_ai_rules.txt")
        subprocess.run(["git", "-C", str(git_repo), "init", "-q", "-b", "release"], check=True)
        subprocess.run(["git", "-C", str(git_repo), "config", "user.email", "ci@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(git_repo), "config", "user.name", "CI"], check=True)
        subprocess.run(["git", "-C", str(git_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(git_repo), "commit", "-q", "-m", "protected release"], check=True)

        # Candidate PR branch weakens manifest AND rewrites same-source candidate anchor AND adds Steam store to AI payload
        subprocess.run(["git", "-C", str(git_repo), "checkout", "-q", "-b", "pr-attack"], check=True)
        shutil.copy2(weak_man, git_repo / "manifest" / MANIFEST_PATH.name)
        (git_repo / "manifest" / "MANIFEST_TRUST_ANCHOR.json").write_text(json.dumps({
            "manifest_sha256": hashlib.sha256(weak_man.read_bytes()).hexdigest(),
            "required_ai_sha256": hashlib.sha256(REQ_AI_PATH.read_bytes()).hexdigest(),
        }), encoding="utf-8")
        shutil.copy2(steam_ai, git_repo / "rules" / "ai_custom.yaml")
        subprocess.run(["git", "-C", str(git_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(git_repo), "commit", "-q", "-m", "pr weakens manifest + candidate anchor"], check=True)

        # CI extracts anchor & prev rules from PROTECTED 'release' branch (never candidate checkout!)
        protected_anchor = tdp / "protected_release_anchor.json"
        protected_anchor.write_text(
            subprocess.check_output(["git", "-C", str(git_repo), "show", "release:manifest/MANIFEST_TRUST_ANCHOR.json"], text=True),
            encoding="utf-8",
        )
        prev_ai_rel = tdp / "rel_ai.yaml"
        prev_dir_rel = tdp / "rel_dir.yaml"
        prev_ai_rel.write_text(subprocess.check_output(["git", "-C", str(git_repo), "show", "release:rules/ai_custom.yaml"], text=True), encoding="utf-8")
        prev_dir_rel.write_text(subprocess.check_output(["git", "-C", str(git_repo), "show", "release:rules/direct_custom.yaml"], text=True), encoding="utf-8")

        p3 = subprocess.run([
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(git_repo / "rules" / "ai_custom.yaml"),
            "--direct", str(git_repo / "rules" / "direct_custom.yaml"),
            "--manifest", str(git_repo / "manifest" / MANIFEST_PATH.name),
            "--trust-anchor", str(protected_anchor),
            "--required-ai", str(git_repo / "rules" / "required_ai_rules.txt"),
            "--psl", str(PSL_PATH),
            "--prev-ai", str(prev_ai_rel), "--prev-direct", str(prev_dir_rel),
        ], capture_output=True, text=True)
        assert p3.returncode == 1 and "ERR_MANIFEST_TRUST_MISMATCH" in p3.stderr, (p3.returncode, p3.stderr)

        # 4. Anchor missing manifest_sha256 -> exit 1
        a_no_man = tdp / "a_no_man.json"
        a_no_man.write_text(json.dumps({"required_ai_sha256": hashlib.sha256(REQ_AI_PATH.read_bytes()).hexdigest()}), encoding="utf-8")
        p4 = subprocess.run([
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(AI_SEED_PATH), "--direct", str(DIR_SEED_PATH),
            "--manifest", str(MANIFEST_PATH), "--trust-anchor", str(a_no_man),
            "--required-ai", str(REQ_AI_PATH), "--psl", str(PSL_PATH), "--bootstrap-mode",
        ], capture_output=True, text=True)
        assert p4.returncode == 1 and "manifest_sha256" in p4.stderr, (p4.returncode, p4.stderr)

        # 5. Anchor missing required_ai_sha256 -> exit 1
        a_no_req = tdp / "a_no_req.json"
        a_no_req.write_text(json.dumps({"manifest_sha256": hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest()}), encoding="utf-8")
        p5 = subprocess.run([
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(AI_SEED_PATH), "--direct", str(DIR_SEED_PATH),
            "--manifest", str(MANIFEST_PATH), "--trust-anchor", str(a_no_req),
            "--required-ai", str(REQ_AI_PATH), "--psl", str(PSL_PATH), "--bootstrap-mode",
        ], capture_output=True, text=True)
        assert p5.returncode == 1 and "required_ai_sha256" in p5.stderr, (p5.returncode, p5.stderr)

        # 6. Tampered required-ai -> exit 1
        bad_req = tdp / "bad_req.txt"
        bad_req.write_text("DOMAIN,other.example.org\n", encoding="utf-8")
        p6 = subprocess.run([
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(AI_SEED_PATH), "--direct", str(DIR_SEED_PATH),
            "--manifest", str(MANIFEST_PATH), "--trust-anchor", str(ANCHOR_PATH),
            "--required-ai", str(bad_req), "--psl", str(PSL_PATH), "--bootstrap-mode",
        ], capture_output=True, text=True)
        assert p6.returncode == 1 and "ERR_REQUIRED_AI_TRUST_MISMATCH" in p6.stderr, (p6.returncode, p6.stderr)

    return "all 6 independent trust-anchor counterexamples (including Git release vs dual-tampered PR) rejected non-zero"
run_case("R15-FIX02-INDEPENDENT-ANCHOR", "r15_fix02", "FIX-02: mandatory trust anchor, dual-digest enforcement & protected release Git fixture", _r15_fix02_independent_anchor)


# === DIRECT RETENTION: NORMALIZED PREVIOUS RELEASE SET (2026-12-03) ===
def _retention_previous():
    return [
        ("DOMAIN", "dl.steam.clngaa.com"),
        ("DOMAIN", "cdn.winget.microsoft.com"),
        ("DOMAIN", "retention-a.example.org"),
        ("DOMAIN", "retention-b.example.org"),
    ]


def _retention_yaml(rules):
    return "payload:\n" + "".join(f"  - {kind},{value}\n" for kind, value in rules)


def _retention_errors(previous, candidate):
    return validate_release_bundle(
        ai_seed, _retention_yaml(candidate), manifest, psl=psl,
        prev_direct_rules=previous,
    )


def _retention_assert_rejected(errs, removed_count=1):
    expected = f"[direct_custom] ERR_UNAPPROVED_DIRECT_REMOVAL: count={removed_count}"
    assert expected in errs, errs
    assert all(value not in e for _, value in _retention_previous() for e in errs), errs


def _retention_add_and_normalize():
    prev = _retention_previous()
    assert_empty(_retention_errors(prev, prev))
    assert_empty(_retention_errors(prev, prev + [("DOMAIN", "retention-new.example.org")]))
    reordered = [(kind.lower(), value.upper()) for kind, value in reversed(prev)]
    assert_empty(_retention_errors(prev, reordered))
    return "unchanged, pure addition, normalized case and reordering accepted"
run_case("DIRECT-RETENTION-ADD", "direct_retention", "Retain all prior rules and permit additions", _retention_add_and_normalize)


def _retention_subthreshold():
    prev = _retention_previous()
    errs = _retention_errors(prev, prev[:1] + prev[2:])
    _retention_assert_rejected(errs)
    assert not any("ERR_ANOMALOUS_DROP" in e for e in errs), errs
    return "one of four removed (25% drop) rejected independently of quantity guard"
run_case("DIRECT-RETENTION-DROP", "direct_retention", "Reject sub-threshold deletion", _retention_subthreshold)


def _retention_equal_count():
    prev = _retention_previous()
    candidate = prev[:1] + prev[2:] + [("DOMAIN", "retention-new.example.org")]
    errs = _retention_errors(prev, candidate)
    _retention_assert_rejected(errs)
    assert not any("ERR_ANOMALOUS_DROP" in e for e in errs), errs
    candidate[3] = ("DOMAIN-SUFFIX", prev[1][1])
    _retention_assert_rejected(_retention_errors(prev, candidate))
    return "same-count replacement and exact-to-suffix substitution rejected"
run_case("DIRECT-RETENTION-SWAP", "direct_retention", "Reject equal-count replacement or rule-type change", _retention_equal_count)


def _retention_existing_drop_guard():
    prev = _retention_previous()[:2]
    errs = _retention_errors(prev, prev[:1])
    _retention_assert_rejected(errs)
    assert any("ERR_ANOMALOUS_DROP" in e for e in errs), errs
    return "both the existing quantity guard and exact retention guard reject 50% drop"
run_case("DIRECT-RETENTION-COEXIST", "direct_retention", "Preserve existing quantity guard", _retention_existing_drop_guard)


def _retention_cli():
    prev = _retention_previous()
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        prev_dir = tdp / "prev_direct.yaml"
        candidate = tdp / "candidate_direct.yaml"
        prev_dir.write_text(_retention_yaml(prev), encoding="utf-8")
        cmd = [
            sys.executable, str(CLI_SCRIPT),
            "--ai", str(AI_SEED_PATH), "--direct", str(candidate),
            "--manifest", str(MANIFEST_PATH), "--trust-anchor", str(ANCHOR_PATH),
            "--required-ai", str(REQ_AI_PATH), "--psl", str(PSL_PATH),
            "--prev-ai", str(AI_SEED_PATH), "--prev-direct", str(prev_dir),
        ]
        for rules in (prev, prev + [("DOMAIN", "retention-new.example.org")]):
            candidate.write_text(_retention_yaml(rules), encoding="utf-8")
            proc = subprocess.run(cmd, capture_output=True, text=True)
            assert proc.returncode == 0, (proc.returncode, proc.stderr)
        for rules in (
            prev[:1] + prev[2:],
            prev[:1] + prev[2:] + [("DOMAIN", "retention-new.example.org")],
        ):
            candidate.write_text(_retention_yaml(rules), encoding="utf-8")
            proc = subprocess.run(cmd, capture_output=True, text=True)
            assert proc.returncode == 1, (proc.returncode, proc.stderr)
            _retention_assert_rejected(proc.stderr.splitlines())
            assert "ERR_ANOMALOUS_DROP" not in proc.stderr, proc.stderr
            assert all(value not in proc.stdout for _, value in prev), proc.stdout
    return "normal CLI accepts retention/addition; sub-threshold deletion and replacement exit 1 with zero domain echo"
run_case("DIRECT-RETENTION-CLI", "direct_retention", "Exercise real normal-mode CLI with previous release files", _retention_cli)


log_dir = os.environ.get("RC2_LOG_DIR")
if log_dir:
    lp = Path(log_dir)
    lp.mkdir(parents=True, exist_ok=True)
    (lp / "py_cli_results.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"\nPython Gate-1 + CLI E2E Total: {len(results)}/{len(results)} PASS")
