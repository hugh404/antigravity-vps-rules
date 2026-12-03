# antigravity-rules (v5.2-rc2-patch3 Public Staging Tree)

Approved public repository staging tree for `ai_custom.yaml` and `direct_custom.yaml` incremental rulesets with Three-Gate CI (`release-gate.yml`).

## Local CI-Equivalent Verification (run from this directory root)

Normal maintenance uses the protected release baseline, not bootstrap mode. With an up-to-date checkout, obtain the previous rule files and independent trust anchor from the same release commit:

```bash
git fetch origin refs/heads/release:refs/remotes/origin/release
baseline=$(git rev-parse refs/remotes/origin/release)
(
  set -e
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  git show "${baseline}:rules/ai_custom.yaml" > "$tmp/ai_custom.yaml"
  git show "${baseline}:rules/direct_custom.yaml" > "$tmp/direct_custom.yaml"
  git show "${baseline}:manifest/MANIFEST_TRUST_ANCHOR.json" > "$tmp/trusted_anchor.json"
  python3 tests/test_validate_rules_and_cli.py
  python3 tests/test_gate3_mock.py
  python3 tests/test_preflight_and_lkg.py
  python3 scripts/preflight_scan.py --root . --allowlist PUBLIC_ALLOWLIST.json --check-git-history
  python3 scripts/validate_rules.py \
    --ai rules/ai_custom.yaml \
    --direct rules/direct_custom.yaml \
    --manifest manifest/ownership_manifest.v5.2-rc2-patch3.json \
    --trust-anchor "$tmp/trusted_anchor.json" \
    --required-ai rules/required_ai_rules.txt \
    --psl data/public_suffix_list.dat \
    --prev-ai "$tmp/ai_custom.yaml" \
    --prev-direct "$tmp/direct_custom.yaml"
)
```

Bootstrap is reserved for explicitly authorized initial repository setup. Do not use it for ordinary rule updates.

## Release maintenance

- Start rule changes from the current protected `release` commit. Preserve the existing rules and use a reviewed PR; do not regenerate the provider files from a stale `main` checkout.
- Gate 1 retains every normalized prior DIRECT rule in normal mode, in addition to the existing quantity-drop, route-conflict and trust-anchor checks. Additions, case normalization and reordering are allowed subject to the other checks. A routine PR cannot delete or replace an existing rule. Intentional removal requires a separately reviewed governance change with narrowly scoped independent authorization; no candidate-controlled exception or bootstrap workaround is provided by this patch.
- After the protected release PR is approved and merged, back-sync `release` into `main` through a protected PR. Recheck both rule files and the resulting branch diff. Clients continue to use `release`; matching rule contents do not require identical commit IDs.
- Keep the public release receipt in the PR or its follow-up record: previous release SHA, reviewed head and CI run, merged release SHA, normalized rule additions and removals, both provider SHA-256 digests from the tested candidate and the merged files. The approved seed list is the initial baseline, not a current inventory of all incremental rules; subsequent approved PRs record incremental ownership.
- Verify deployed rule content separately from CI: the merged file digests must agree with the tested candidate. Keep client provider update time, counts, cache digest and observed rule/route evidence in a separate redacted device acceptance record, not in this public repository.

> **Runtime Boundary**: CI validates candidate rule files and isolated Mihomo loading. It does not establish current client cache state, actual client routing, or authorization for production deployment.
