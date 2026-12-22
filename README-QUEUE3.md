# Queue #3 provenance_analyzer — push-ready, not pushed

Daniel directed "Proceed queue #3" then "Merge" 2026-12-16 evening CST.
Built locally, 6/6 tests pass (re-run 2026-12-16 18:14 CST look-back).
PR blocked: creating branch queue3/provenance-analyzer returned 403
"Resource not accessible by integration" — GitHub App lacks write/branch
access to danpennic-sys/snoop-blocker. No branch/commit/PR/merge made.

## Files (repo paths) + SHA-256
- analyst/provenance_analyzer.py — 307b3dee72ad35d77f97dbd2ef6437f40c0b0fd05225e235c85ed6f080a719f7
- tests/test_provenance_analyzer.py — 091d90a7476acb0c2c0b96ded5cccd5dca700ae1a7ea2a84e6602d98f90a4a19
- records/analyst/provenance/provenance_report.json — f29c4fbb7d5d7869fa4bb2c936bff6946c29449521c3ad417d1b245649954ab2 (synthetic positive-control fixture, labeled, not evidence)
- records/analyst/provenance/verification.txt — b757f60010f6b5626b6feb96a61f85eeaf5f10dd505734e7ee6f89100b995c7d

Target: PR against experiment/v0.7-file-open (head 6e3a03d when checked).
Spec: gaps/cycles are findings not rejections; malformed schema and
unknown fields rejected as derived findings only; source records never
mutated/deleted/replaced; deterministic sorted output; no admission
change, execution, or network. Local only — not CI-proven.

## One-step unblock (Daniel's choice)
A) Add snoop-blocker to the Muse GitHub App's selected repositories
   (install/settings link generated fresh in chat), then say "push Queue #3".
B) Create branch queue3/provenance-analyzer from experiment/v0.7-file-open
   himself, then say so — still needs App write access to push files.

## Discrepancy found while verifying (2026-12-16)
The shared "Stage 1 CI Verification" chat reports Queue #1/#2 artifacts
(records/analyst/dedup/..., records/analyst/verify/..., commit 6b6f723,
manifest PASS 22/22, dedup PASS 17/17). Checked directly via GitHub
connector: branch experiment/v0.7-file-open head is 6e3a03d and there is
NO records/ tree on it. So Queue #1/#2 completion stays REPORTED, not
verified on this branch — the artifacts may live elsewhere (another
branch/workstation) or not at all. Do not cite them as in-repo until
Daniel points to where they are.
Stage 1 itself is VERIFIED: runs #1-2 failed (739795e, 215c8ec missing
ci/stage1_smoke.py), #3 at 1eacc26 through #6 succeeded.
