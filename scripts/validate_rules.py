#!/usr/bin/env python3
"""
v5.2-rc2-patch3 Gate-1 Real CLI Validator, Independent Trust Anchor, Official Mozilla PSL & Zero-Echo Privacy Gate
Fixes R15 FIX-02:
  - --trust-anchor is MANDATORY (required=True) in CLI
  - Trust anchor MUST contain BOTH non-empty 64-hex SHA-256 digests: manifest_sha256 AND required_ai_sha256
  - Rejects missing, malformed, or mismatched digests (cannot weaken manifest or required-ai against independent anchor)
  - Rejects --bootstrap-mode combined with --prev-ai/--prev-direct; normal mode strictly requires valid non-empty prev history
  - Preserves all schema, PSL, conservative keyword/suffix overlap, bidirectional cross-version & zero-echo privacy checks
"""
import argparse
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path
import yaml

ALLOWED_RULE_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
EXTRA_FORBIDDEN_BROAD_ROOTS = {
    "google.com", "googleapis.com", "googleusercontent.com", "usercontent.goog", "gstatic.com",
    "amazonaws.com", "cloudfront.net", "akamaihd.net", "akamaized.net", "github.com",
    "githubusercontent.com", "cloudflare.com", "microsoft.com", "apple.com", "azure.com",
    "fastly.net", "jsdelivr.net", "cloudinary.com",
}
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SECRET_PATTERNS = [
    (re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"), "PRIV_IPV4"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "PRIV_UUID"),
    (re.compile(r"(?:password|passwd|secret|token|short-id|public-key|dialer-proxy|private-key)", re.I), "PRIV_KEY"),
    (re.compile(r"\bxn--[a-z0-9-]+\.", re.I), "PRIV_PUNYCODE"),
]
MAX_FILE_BYTES = 65536


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_valid_sha256(val: object) -> bool:
    return isinstance(val, str) and bool(SHA256_HEX_RE.fullmatch(val.strip()))


class PublicSuffixMatcher:
    """Offline Mozilla Public Suffix List matcher (ICANN + PRIVATE sections)."""

    def __init__(self, psl_path: Path):
        if not psl_path.exists():
            raise FileNotFoundError(f"PSL file not found: {psl_path}")
        self.exact: set[str] = set()
        self.wildcards: set[str] = set()
        self.exceptions: set[str] = set()
        for raw in psl_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("//"):
                continue
            try:
                norm = line.lstrip("!*.").encode("idna").decode("ascii").lower()
            except Exception:
                continue
            if line.startswith("!"):
                self.exceptions.add(norm)
            elif line.startswith("*."):
                self.wildcards.add(norm)
            else:
                self.exact.add(norm)

    def is_public_suffix(self, ascii_domain: str) -> bool:
        d = ascii_domain.lower().strip(".")
        if d in self.exceptions:
            return False
        if d in self.exact:
            return True
        parts = d.split(".")
        if len(parts) >= 2:
            parent = ".".join(parts[1:])
            if parent in self.wildcards:
                return True
        return False


class UniqueKeyLoader(yaml.SafeLoader):
    """YAML SafeLoader rejecting duplicate keys."""


def _construct_mapping_no_dupes(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ValueError("ERR_YAML_DUPLICATE_KEY")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_no_dupes,
)


def is_domain_covered_by_suffix(domain: str, suffix: str) -> bool:
    d, s = domain.lower(), suffix.lower()
    return d == s or d.endswith("." + s)


def classify_domain_relation(a: tuple[str, str], b: tuple[str, str]) -> str:
    at, av = a
    bt, bv = b
    if at == "DOMAIN" and bt == "DOMAIN":
        return "DEFINITE_COVER" if av == bv else "PROVABLY_DISJOINT"
    if at == "DOMAIN" and bt == "DOMAIN-SUFFIX":
        return "DEFINITE_COVER" if is_domain_covered_by_suffix(av, bv) else "PROVABLY_DISJOINT"
    if at == "DOMAIN-SUFFIX" and bt == "DOMAIN":
        return "DEFINITE_COVER" if is_domain_covered_by_suffix(bv, av) else "PROVABLY_DISJOINT"
    if at == "DOMAIN-SUFFIX" and bt == "DOMAIN-SUFFIX":
        if is_domain_covered_by_suffix(av, bv) or is_domain_covered_by_suffix(bv, av):
            return "DEFINITE_COVER"
        return "PROVABLY_DISJOINT"
    if at == "DOMAIN-KEYWORD" and bt == "DOMAIN":
        return "DEFINITE_COVER" if av in bv else "PROVABLY_DISJOINT"
    if bt == "DOMAIN-KEYWORD" and at == "DOMAIN":
        return "DEFINITE_COVER" if bv in av else "PROVABLY_DISJOINT"
    if at == "DOMAIN-KEYWORD" and bt == "DOMAIN-SUFFIX":
        return "DEFINITE_COVER" if av in bv else "POTENTIAL_OVERLAP"
    if bt == "DOMAIN-KEYWORD" and at == "DOMAIN-SUFFIX":
        return "DEFINITE_COVER" if bv in av else "POTENTIAL_OVERLAP"
    if at == "DOMAIN-KEYWORD" and bt == "DOMAIN-KEYWORD":
        return "DEFINITE_COVER" if (av in bv or bv in av) else "POTENTIAL_OVERLAP"
    return "PROVABLY_DISJOINT"


def domains_conflict(a: tuple[str, str], b: tuple[str, str], *, reject_potential_overlap: bool = True) -> bool:
    rel = classify_domain_relation(a, b)
    if rel == "DEFINITE_COVER":
        return True
    if rel == "POTENTIAL_OVERLAP" and reject_potential_overlap:
        return True
    return False


def scan_privacy(raw_text: str, private_denylist: list[str] | None = None, file_label: str = "input") -> list[str]:
    errs = []
    for lineno, line in enumerate(raw_text.splitlines(), 1):
        for rx, code in SECRET_PATTERNS:
            if rx.search(line):
                errs.append(f"[{file_label}:L{lineno}] {code}: sensitive pattern matched (value redacted)")
        for term in (private_denylist or []):
            t = term.strip()
            if t and t.lower() in line.lower():
                errs.append(f"[{file_label}:L{lineno}] PRIV_DENYLIST: private denylist term matched (value redacted)")
    return errs


def validate_domain_syntax(val: str, psl: PublicSuffixMatcher | None = None) -> list[str]:
    if not val or len(val) > 253 or val.startswith(".") or val.endswith(".") or ".." in val:
        return ["ERR_DOMAIN_FORMAT"]
    if any(ch in val for ch in ("*", "/", ":", " ", "?", "#", "@", "\t", "\n")):
        return ["ERR_DOMAIN_FORBIDDEN_CHAR"]
    try:
        ipaddress.ip_address(val)
        return ["ERR_DOMAIN_RAW_IP"]
    except ValueError:
        pass
    try:
        ascii_val = val.encode("idna").decode("ascii").lower()
    except Exception:
        return ["ERR_DOMAIN_INVALID_IDNA"]
    labels = ascii_val.split(".")
    if len(labels) < 2:
        return ["ERR_DOMAIN_SINGLE_LABEL"]
    for lbl in labels:
        if not DOMAIN_LABEL_RE.match(lbl):
            return ["ERR_DOMAIN_INVALID_LABEL"]
    if ascii_val in EXTRA_FORBIDDEN_BROAD_ROOTS:
        return ["ERR_DOMAIN_BROAD_ROOT"]
    if psl is not None and psl.is_public_suffix(ascii_val):
        return ["ERR_DOMAIN_PUBLIC_SUFFIX"]
    return []


def validate_manifest_schema(manifest: object) -> list[str]:
    errs: list[str] = []
    if not isinstance(manifest, dict) or not manifest:
        return ["[manifest] ERR_MANIFEST_SCHEMA: manifest must be a non-empty JSON object"]
    mv = manifest.get("manifest_version")
    if not isinstance(mv, str) or not mv.startswith("v5.2-rc2"):
        errs.append("[manifest] ERR_MANIFEST_SCHEMA: invalid or missing manifest_version")
    if manifest.get("cross_platform_verified") is not True:
        errs.append("[manifest] ERR_MANIFEST_SCHEMA: cross_platform_verified must be true")

    required_nonempty_lists = [
        ("approved_rc2_ai_conditions", 100),
        ("public_fixed_direct_domains", 25),
        ("protected_store_and_business_conditions", 5),
        ("custom_remote_providers", 2),
        ("legacy_mrs_providers", 8),
    ]
    for key, min_len in required_nonempty_lists:
        val = manifest.get(key)
        if not isinstance(val, list) or len(val) < min_len or not all(isinstance(x, str) and x.strip() for x in val):
            errs.append(f"[manifest] ERR_MANIFEST_SCHEMA: {key} must be a list of >={min_len} strings")

    kw_pol = manifest.get("transitional_keyword_policy")
    if not isinstance(kw_pol, dict):
        errs.append("[manifest] ERR_MANIFEST_SCHEMA: missing transitional_keyword_policy object")
    else:
        for k in ("remote_ai_custom_keywords_allowed", "remote_direct_custom_keywords_allowed"):
            if not isinstance(kw_pol.get(k), list):
                errs.append(f"[manifest] ERR_MANIFEST_SCHEMA: transitional_keyword_policy.{k} must be a list")

    return errs


def validate_single_ruleset(
    raw_text: str,
    *,
    authorized_keywords: set[str],
    psl: PublicSuffixMatcher | None = None,
    file_label: str = "ruleset",
    allow_empty: bool = False,
    prev_rules: list[tuple[str, str]] | None = None,
    required_protected_rules: list[tuple[str, str]] | None = None,
    max_drop_ratio: float = 0.30,
    private_denylist: list[str] | None = None,
) -> tuple[list[tuple[str, str]], list[str]]:
    errors = []

    priv_errs = scan_privacy(raw_text, private_denylist, file_label=file_label)
    if priv_errs:
        return [], priv_errs

    raw_bytes = raw_text.encode("utf-8")
    if len(raw_bytes) > MAX_FILE_BYTES:
        errors.append(f"[{file_label}] ERR_FILE_SIZE: {len(raw_bytes)} exceeds limit {MAX_FILE_BYTES}")

    try:
        docs = list(yaml.load_all(raw_text, Loader=UniqueKeyLoader))
    except ValueError as e:
        if "ERR_YAML_DUPLICATE_KEY" in str(e):
            return [], errors + [f"[{file_label}] ERR_YAML_DUPLICATE_KEY: duplicate YAML mapping key"]
        return [], errors + [f"[{file_label}] ERR_YAML_PARSE: invalid YAML structure"]
    except Exception:
        return [], errors + [f"[{file_label}] ERR_YAML_PARSE: invalid YAML syntax"]

    if len(docs) != 1:
        return [], errors + [f"[{file_label}] ERR_YAML_MULTIDOC: expected 1 document, found {len(docs)}"]
    doc = docs[0]
    if not isinstance(doc, dict):
        return [], errors + [f"[{file_label}] ERR_YAML_ROOT_TYPE: root must be a mapping"]
    unknown_keys = set(doc.keys()) - {"payload"}
    if unknown_keys:
        errors.append(f"[{file_label}] ERR_YAML_UNKNOWN_KEYS: count={len(unknown_keys)}")
    if "payload" not in doc:
        return [], errors + [f"[{file_label}] ERR_YAML_MISSING_PAYLOAD"]
    payload = doc["payload"]
    if not isinstance(payload, list):
        return [], errors + [f"[{file_label}] ERR_YAML_PAYLOAD_TYPE: must be list"]
    if len(payload) == 0 and not allow_empty:
        errors.append(f"[{file_label}] ERR_EMPTY_PAYLOAD: empty payload forbidden")

    parsed: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for idx, item in enumerate(payload):
        if not isinstance(item, str):
            errors.append(f"[{file_label}:payload[{idx}]] ERR_NON_STRING: got {type(item).__name__}")
            continue
        s = item.strip()
        parts = [p.strip() for p in s.split(",")]
        if len(parts) != 2:
            errors.append(f"[{file_label}:payload[{idx}]] ERR_RULE_ARITY: expected 'TYPE,VALUE' with no policy target")
            continue
        rtype, val = parts[0].upper(), parts[1].lower()
        if rtype not in ALLOWED_RULE_TYPES:
            errors.append(f"[{file_label}:payload[{idx}]] ERR_RULE_TYPE_NOT_ALLOWED")
            continue
        if rtype == "DOMAIN-KEYWORD":
            if val not in authorized_keywords:
                errors.append(f"[{file_label}:payload[{idx}]] ERR_UNAUTHORIZED_KEYWORD")
                continue
        else:
            dom_errs = validate_domain_syntax(val, psl=psl)
            if dom_errs:
                for code in dom_errs:
                    errors.append(f"[{file_label}:payload[{idx}]] {code}")
                continue
        key = (rtype, val)
        if key in seen:
            errors.append(f"[{file_label}:payload[{idx}]] ERR_DUPLICATE_ENTRY")
            continue
        seen.add(key)
        parsed.append(key)

    if prev_rules:
        drop_ratio = (len(prev_rules) - len(parsed)) / len(prev_rules)
        if drop_ratio > max_drop_ratio:
            errors.append(
                f"[{file_label}] ERR_ANOMALOUS_DROP: prev={len(prev_rules)}, curr={len(parsed)} ({drop_ratio:.1%} > {max_drop_ratio:.0%})"
            )

    for idx_req, req in enumerate(required_protected_rules or []):
        if req not in seen:
            errors.append(f"[{file_label}] ERR_MISSING_PROTECTED_RULE: index={idx_req}")

    return parsed, errors


def validate_release_bundle(
    ai_yaml: str,
    direct_yaml: str,
    manifest: dict,
    *,
    psl: PublicSuffixMatcher | None = None,
    prev_ai_rules: list[tuple[str, str]] | None = None,
    prev_direct_rules: list[tuple[str, str]] | None = None,
    required_ai_rules: list[tuple[str, str]] | None = None,
    private_denylist: list[str] | None = None,
) -> list[str]:
    manifest_errs = validate_manifest_schema(manifest)
    if manifest_errs:
        return manifest_errs

    kw_policy = manifest["transitional_keyword_policy"]
    remote_ai_kw = set(kw_policy["remote_ai_custom_keywords_allowed"])
    remote_dir_kw = set(kw_policy["remote_direct_custom_keywords_allowed"])

    ai_rules, ai_errs = validate_single_ruleset(
        ai_yaml,
        authorized_keywords=remote_ai_kw,
        psl=psl,
        file_label="ai_custom",
        prev_rules=prev_ai_rules,
        required_protected_rules=required_ai_rules,
        private_denylist=private_denylist,
    )
    direct_rules, dir_errs = validate_single_ruleset(
        direct_yaml,
        authorized_keywords=remote_dir_kw,
        psl=psl,
        file_label="direct_custom",
        prev_rules=prev_direct_rules,
        private_denylist=private_denylist,
    )
    errors = list(ai_errs) + list(dir_errs)
    if any("PRIV_" in e for e in errors):
        return errors

    # Normal CLI mode loads normalized previous rules from protected release.
    # Count-based drop checks alone cannot detect same-count replacements.
    # Fail closed: routine release PRs must retain every prior DIRECT rule.
    removed_direct = set(prev_direct_rules or []) - set(direct_rules)
    if removed_direct:
        errors.append(
            f"[direct_custom] ERR_UNAPPROVED_DIRECT_REMOVAL: count={len(removed_direct)}"
        )

    for ai_i, a in enumerate(ai_rules):
        for di_i, d in enumerate(direct_rules):
            if domains_conflict(a, d, reject_potential_overlap=True):
                errors.append(f"[cross-set] ERR_CONFLICT: ai_custom[{ai_i}] vs direct_custom[{di_i}]")

    for di_i, d in enumerate(direct_rules):
        for pa_i, pa in enumerate(prev_ai_rules or []):
            if domains_conflict(d, pa, reject_potential_overlap=True):
                errors.append(f"[cross-version-ai-to-direct] ERR_DOWNGRADE: direct_custom[{di_i}] vs prev_ai[{pa_i}]")
    for ai_i, a in enumerate(ai_rules):
        for pd_i, pd in enumerate(prev_direct_rules or []):
            if domains_conflict(a, pd, reject_potential_overlap=True):
                errors.append(f"[cross-version-direct-to-ai] ERR_HIJACK: ai_custom[{ai_i}] vs prev_direct[{pd_i}]")

    protected_non_ai = [
        (k.split(",")[0], k.split(",")[1].lower())
        for k in (manifest["public_fixed_direct_domains"] + manifest["protected_store_and_business_conditions"])
        if k.split(",")[0] in ALLOWED_RULE_TYPES
    ]
    for ai_i, a in enumerate(ai_rules):
        for p_i, p in enumerate(protected_non_ai):
            if domains_conflict(a, p, reject_potential_overlap=True):
                errors.append(f"[protected-route] ERR_CONFLICT: ai_custom[{ai_i}] vs protected[{p_i}]")

    local_ai = [
        (k.split(",")[0], k.split(",")[1].lower())
        for k in manifest["approved_rc2_ai_conditions"]
        if k.split(",")[0] in ALLOWED_RULE_TYPES
    ]
    protected_store = [
        (k.split(",")[0], k.split(",")[1].lower())
        for k in manifest["protected_store_and_business_conditions"]
        if k.split(",")[0] in ALLOWED_RULE_TYPES
    ]
    for di_i, d in enumerate(direct_rules):
        for la_i, la in enumerate(local_ai):
            reject_pot = la[0] != "DOMAIN-KEYWORD"
            if domains_conflict(d, la, reject_potential_overlap=reject_pot):
                errors.append(f"[ai-downgrade] ERR_CONFLICT: direct_custom[{di_i}] vs local_ai[{la_i}]")
        for ps_i, ps in enumerate(protected_store):
            if domains_conflict(d, ps, reject_potential_overlap=True):
                errors.append(f"[protected-store] ERR_CONFLICT: direct_custom[{di_i}] vs protected_store[{ps_i}]")

    return errors


def load_rules_file_for_prev(path: Path, psl: PublicSuffixMatcher | None = None) -> list[tuple[str, str]]:
    if not path.is_file():
        raise ValueError(f"ERR_INVALID_PREV_HISTORY: file not found ({path.name})")
    raw = path.read_text(encoding="utf-8")
    parsed, errs = validate_single_ruleset(
        raw,
        authorized_keywords=set(),
        psl=psl,
        file_label=f"prev:{path.name}",
        allow_empty=False,
    )
    if errs or not parsed:
        raise ValueError(f"ERR_INVALID_PREV_HISTORY: {path.name} failed strict validation ({len(errs)} error(s))")
    return parsed


def load_required_ai_rules(path: Path, psl: PublicSuffixMatcher | None = None) -> list[tuple[str, str]]:
    if not path.is_file():
        raise ValueError("ERR_FILE_NOT_FOUND: required-ai")
    out: list[tuple[str, str]] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = [x.strip() for x in s.split(",")]
        if len(parts) != 2:
            raise ValueError(f"ERR_INVALID_REQUIRED_AI: line {idx} must be TYPE,VALUE")
        rtype, val = parts[0].upper(), parts[1].lower()
        if rtype not in {"DOMAIN", "DOMAIN-SUFFIX"}:
            raise ValueError(f"ERR_INVALID_REQUIRED_AI: line {idx} invalid type")
        if validate_domain_syntax(val, psl=psl):
            raise ValueError(f"ERR_INVALID_REQUIRED_AI: line {idx} invalid domain")
        out.append((rtype, val))
    if not out:
        raise ValueError("ERR_INVALID_REQUIRED_AI: required-ai list cannot be empty")
    return out


def verify_independent_trust_anchor(ta_path: Path, man_path: Path, req_path: Path) -> None:
    """FIX-02: Enforce BOTH non-empty valid 64-hex SHA-256 digests in the independent trust anchor."""
    if not ta_path.is_file():
        raise ValueError("ERR_FILE_NOT_FOUND: trust-anchor")
    ta = json.loads(ta_path.read_text(encoding="utf-8"))
    if not isinstance(ta, dict):
        raise ValueError("ERR_INVALID_TRUST_ANCHOR: trust anchor must be a JSON object")

    exp_man_sha = ta.get("manifest_sha256")
    if not is_valid_sha256(exp_man_sha):
        raise ValueError("ERR_INVALID_TRUST_ANCHOR: missing or invalid 64-hex manifest_sha256")

    exp_req_sha = ta.get("required_ai_sha256")
    if not is_valid_sha256(exp_req_sha):
        raise ValueError("ERR_INVALID_TRUST_ANCHOR: missing or invalid 64-hex required_ai_sha256")

    if sha256_file(man_path) != exp_man_sha.strip():
        raise ValueError("ERR_MANIFEST_TRUST_MISMATCH: manifest SHA-256 does not match independent trust anchor")

    if sha256_file(req_path) != exp_req_sha.strip():
        raise ValueError("ERR_REQUIRED_AI_TRUST_MISMATCH: required-ai SHA-256 does not match independent trust anchor")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="v5.2-rc2-patch3 Gate-1 Strict Release Rules Validator CLI")
    ap.add_argument("--ai", required=True, help="Path to candidate rules/ai_custom.yaml")
    ap.add_argument("--direct", required=True, help="Path to candidate rules/direct_custom.yaml")
    ap.add_argument("--manifest", required=True, help="Path to ownership_manifest JSON")
    ap.add_argument("--psl", required=True, help="Path to pinned Mozilla public_suffix_list.dat")
    ap.add_argument("--required-ai", required=True, help="Mandatory path to newline-separated required protected AI rules")
    ap.add_argument("--trust-anchor", required=True, help="MANDATORY path to independently sourced trust anchor JSON (must pin both manifest_sha256 and required_ai_sha256)")
    ap.add_argument("--prev-ai", help="Path to previous release ai_custom.yaml")
    ap.add_argument("--prev-direct", help="Path to previous release direct_custom.yaml")
    ap.add_argument("--private-denylist", help="Optional local-only untracked private denylist file")
    ap.add_argument("--bootstrap-mode", action="store_true", help="Explicit one-time initial repo bootstrap mode (forbids --prev-ai/--prev-direct)")
    args = ap.parse_args(argv)

    try:
        if args.bootstrap_mode:
            if args.prev_ai or args.prev_direct:
                print("[GATE1-FAIL] ERR_BOOTSTRAP_WITH_PREV: do not combine --bootstrap-mode with --prev-ai/--prev-direct", file=sys.stderr)
                return 2
        else:
            if not args.prev_ai or not args.prev_direct:
                print("[GATE1-FAIL] ERR_MISSING_PREV_RELEASE: provide --prev-ai and --prev-direct, or pass --bootstrap-mode explicitly", file=sys.stderr)
                return 2

        ai_path = Path(args.ai)
        dir_path = Path(args.direct)
        man_path = Path(args.manifest)
        psl_path = Path(args.psl)
        req_path = Path(args.required_ai)
        ta_path = Path(args.trust_anchor)
        for label, p in [("ai", ai_path), ("direct", dir_path), ("manifest", man_path), ("psl", psl_path), ("required-ai", req_path), ("trust-anchor", ta_path)]:
            if not p.is_file():
                print(f"[GATE1-FAIL] ERR_FILE_NOT_FOUND: {label}", file=sys.stderr)
                return 2

        # FIX-02: Always enforce BOTH manifest_sha256 and required_ai_sha256 against independent trust anchor
        verify_independent_trust_anchor(ta_path, man_path, req_path)

        psl = PublicSuffixMatcher(psl_path)
        manifest = json.loads(man_path.read_text(encoding="utf-8"))
        ai_txt = ai_path.read_text(encoding="utf-8")
        dir_txt = dir_path.read_text(encoding="utf-8")

        req_ai = load_required_ai_rules(req_path, psl=psl)
        prev_ai = load_rules_file_for_prev(Path(args.prev_ai), psl=psl) if args.prev_ai else None
        prev_dir = load_rules_file_for_prev(Path(args.prev_direct), psl=psl) if args.prev_direct else None

        denylist = None
        if args.private_denylist:
            dp = Path(args.private_denylist)
            if not dp.is_file():
                print("[GATE1-FAIL] ERR_FILE_NOT_FOUND: private-denylist", file=sys.stderr)
                return 2
            denylist = [x.strip() for x in dp.read_text(encoding="utf-8").splitlines() if x.strip() and not x.startswith("#")]

        errs = validate_release_bundle(
            ai_txt,
            dir_txt,
            manifest,
            psl=psl,
            prev_ai_rules=prev_ai,
            prev_direct_rules=prev_dir,
            required_ai_rules=req_ai,
            private_denylist=denylist,
        )
        if errs:
            for e in errs:
                print(f"[GATE1-FAIL] {e}", file=sys.stderr)
            return 1

        print("[GATE1-PASS] All independent trust-anchor, manifest, YAML, PSL, required-ai, conflict, and privacy checks passed.")
        return 0
    except ValueError as exc:
        print(f"[GATE1-FAIL] {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[GATE1-FAIL] ERR_UNHANDLED: {type(exc).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
