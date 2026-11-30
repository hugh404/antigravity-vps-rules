# antigravity-rules (v5.2-rc2-patch3 Public Staging Tree)

Approved public repository staging tree for `ai_custom.yaml` and `direct_custom.yaml` incremental rulesets with Three-Gate CI (`release-gate.yml`).

## Local CI-Equivalent Verification (run from this directory root)

```bash
python3 tests/test_validate_rules_and_cli.py
python3 tests/test_gate3_mock.py
python3 tests/test_preflight_and_lkg.py
python3 scripts/preflight_scan.py --root . --allowlist PUBLIC_ALLOWLIST.json --check-git-history
python3 scripts/validate_rules.py \
  --ai rules/ai_custom.yaml \
  --direct rules/direct_custom.yaml \
  --manifest manifest/ownership_manifest.v5.2-rc2-patch3.json \
  --trust-anchor manifest/MANIFEST_TRUST_ANCHOR.json \
  --required-ai rules/required_ai_rules.txt \
  --psl data/public_suffix_list.dat \
  --bootstrap-mode
```

> **Runtime Boundary**: Real `mihomo v1.19.33` Gate 2/3 execution, GitHub branch protection, and live client runtime validation remain `PENDING_RUNTIME_VALIDATION` until authorized.

<!-- CI smoke test for the protected release trust anchor. -->
